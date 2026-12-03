package fr.xephi.authme.listener.packetevents;

import com.github.retrooper.packetevents.event.PacketListenerAbstract;
import com.github.retrooper.packetevents.event.PacketReceiveEvent;
import com.github.retrooper.packetevents.netty.channel.ChannelHelper;
import com.github.retrooper.packetevents.protocol.packettype.PacketType;
import com.github.retrooper.packetevents.protocol.packettype.PacketTypeCommon;
import com.github.retrooper.packetevents.protocol.player.ClientVersion;
import com.github.retrooper.packetevents.protocol.player.User;
import com.github.retrooper.packetevents.wrapper.login.client.WrapperLoginClientEncryptionResponse;
import com.github.retrooper.packetevents.wrapper.login.client.WrapperLoginClientLoginStart;
import com.github.retrooper.packetevents.wrapper.login.server.WrapperLoginServerEncryptionRequest;
import fr.xephi.authme.ConsoleLogger;
import fr.xephi.authme.data.auth.PlayerAuth;
import fr.xephi.authme.datasource.DataSource;
import fr.xephi.authme.output.ConsoleLoggerFactory;
import fr.xephi.authme.service.BukkitService;
import fr.xephi.authme.service.PendingPremiumCache;
import fr.xephi.authme.service.PremiumLoginVerifier;
import io.netty.channel.ChannelPipeline;
import io.netty.channel.Channel;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.net.InetSocketAddress;
import java.security.GeneralSecurityException;
import java.util.Locale;
import java.util.UUID;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Intercepts {@code LOGIN_START} and {@code ENCRYPTION_RESPONSE} packets to perform
 * a cryptographic premium identity check against Mojang's session server.
 *
 * <p>Premium players are cancelled and sent a synthetic {@code EncryptionRequest}; the
 * {@code ENCRYPTION_RESPONSE} is decrypted and verified with Mojang ({@code hasJoined})
 * on an async thread, then the {@code LOGIN_START} is re-injected so vanilla completes
 * the login. Non-premium packets pass through unmodified.</p>
 */
public class PremiumVerificationPacketListener extends PacketListenerAbstract {

    private static final Pattern VALID_USERNAME = Pattern.compile("^[a-zA-Z0-9_]{2,16}$");

    private final ConsoleLogger logger = ConsoleLoggerFactory.get(PremiumVerificationPacketListener.class);

    private final DataSource dataSource;
    private final PremiumLoginVerifier loginVerifier;
    private final PendingPremiumCache pendingPremiumCache;
    private final BukkitService bukkitService;

    public PremiumVerificationPacketListener(DataSource dataSource, PremiumLoginVerifier loginVerifier,
                                             PendingPremiumCache pendingPremiumCache, BukkitService bukkitService) {
        this.dataSource = dataSource;
        this.loginVerifier = loginVerifier;
        this.pendingPremiumCache = pendingPremiumCache;
        this.bukkitService = bukkitService;
    }

    @Override
    public void onPacketReceive(PacketReceiveEvent event) {
        PacketTypeCommon packetType = event.getPacketType();
        if (packetType == PacketType.Login.Client.LOGIN_START) {
            handleLoginStart(event);
        } else if (packetType == PacketType.Login.Client.ENCRYPTION_RESPONSE) {
            handleEncryptionResponse(event);
        }
    }

    private void handleLoginStart(PacketReceiveEvent event) {
        WrapperLoginClientLoginStart wrapper = new WrapperLoginClientLoginStart(event);
        String username = wrapper.getUsername();
        if (username == null || !VALID_USERNAME.matcher(username).matches()) {
            return;
        }

        User user = event.getUser();
        ClientVersion clientVersion = user.getClientVersion();
        String connectionKey = connectionKey(user);
        // A reused socket/new login attempt must never inherit an earlier grant, even when
        // this account currently takes the ordinary non-premium login path.
        loginVerifier.removeVerified(username, user.getAddress());
        // MC >= 1.20.2 includes the player UUID in LOGIN_START; must be forwarded when re-injecting
        UUID playerUUID = wrapper.getPlayerUUID().orElse(null);

        event.setCancelled(true);

        // DB lookup must happen off the Netty event loop to avoid blocking
        bukkitService.runTaskAsynchronously(() -> {
            if (!isChannelActive(user)) return;
            String lowerName = username.toLowerCase(Locale.ROOT);
            PlayerAuth auth;
            try {
                auth = dataSource.getAuth(lowerName);
            } catch (RuntimeException e) {
                // The login start was cancelled above: never leave the client hanging
                user.closeConnection();
                throw e;
            }

            if ((auth != null && auth.isPremium()) || pendingPremiumCache.isPending(lowerName)) {
                byte[] verifyToken = loginVerifier.startVerification(connectionKey, username, playerUUID);
                user.sendPacket(new WrapperLoginServerEncryptionRequest(
                    "", loginVerifier.getPublicKey(), verifyToken, true));
            } else {
                // Not premium (and not pending) — resume normal login without verification
                resumeLogin(user, username, clientVersion, playerUUID);
            }
        });
    }

    private void handleEncryptionResponse(PacketReceiveEvent event) {
        User user = event.getUser();
        String connectionKey = connectionKey(user);

        String username = loginVerifier.getPendingUsername(connectionKey);
        if (username == null) { // pending entries always carry a non-null username
            return;
        }
        // Read playerUUID BEFORE completeVerification() removes the pending record
        UUID playerUUID = loginVerifier.getPendingPlayerUUID(connectionKey);
        ClientVersion clientVersion = user.getClientVersion();

        WrapperLoginClientEncryptionResponse wrapper = new WrapperLoginClientEncryptionResponse(event);
        event.setCancelled(true);

        byte[] encVerifyToken = wrapper.getEncryptedVerifyToken().orElse(null);
        byte[] sharedSecret = null;
        if (encVerifyToken == null) {
            // A premium handshake was attempted. Never resume this connection after a failure:
            // another same-name connection may have populated the shared verification cache.
            logger.warning("Player '" + username + "' returned a signed nonce during premium "
                + "verification (expected plain verify token). Closing the connection.");
        } else {
            // RSA-decrypt the shared secret synchronously on the event loop so that Netty
            // encryption is installed before the client's next (already AES-encrypted) packet.
            try {
                sharedSecret = loginVerifier.decryptData(wrapper.getEncryptedSharedSecret());
            } catch (GeneralSecurityException e) {
                logger.warning("RSA decryption failed for '" + username + "': " + e.getMessage());
            }
        }
        if (sharedSecret == null) {
            loginVerifier.cleanupPending(connectionKey);
            user.closeConnection();
            return;
        }

        // Step 2: Install AES cipher handlers in the Netty pipeline synchronously.
        if (!enableChannelEncryption(user.getChannel(), sharedSecret)) {
            loginVerifier.cleanupPending(connectionKey);
            user.closeConnection();
            return;
        }

        // Step 3: Async — verify the token and call Mojang's hasJoined endpoint.
        loginVerifier.completeVerification(connectionKey, sharedSecret, encVerifyToken)
            .thenAccept(maybeUuid -> finishVerification(user, username, clientVersion, playerUUID, maybeUuid))
            .exceptionally(ex -> {
                logger.warning("Unexpected error during premium verification for '"
                    + username + "': " + ex.getMessage());
                user.closeConnection();
                return null;
            });
    }

    /**
     * Installs AES/CFB8 cipher handlers into the Netty pipeline, on the channel's event-loop
     * thread. Positions follow vanilla {@code Connection.setupEncryption()}: {@code decrypt}
     * before {@code splitter} and {@code encrypt} before {@code prepender}.
     */
    private boolean enableChannelEncryption(Object channel, byte[] sharedSecret) {
        try {
            Cipher decryptCipher = createCipher(Cipher.DECRYPT_MODE, sharedSecret);
            Cipher encryptCipher = createCipher(Cipher.ENCRYPT_MODE, sharedSecret);

            ChannelPipeline pipeline = (ChannelPipeline) ChannelHelper.getPipeline(channel);
            pipeline.addBefore("splitter", "decrypt", new AesCfb8Decoder(decryptCipher));
            pipeline.addBefore("prepender", "encrypt", new AesCfb8Encoder(encryptCipher));
            return true;
        } catch (GeneralSecurityException | RuntimeException e) {
            logger.warning("Failed to install AES cipher handlers: " + e.getMessage());
            return false;
        }
    }

    /** A failed handshake must never borrow a different connection's username-cached proof. */
    void finishVerification(User user, String username, ClientVersion version, UUID profileId,
                            Optional<UUID> verified) {
        if (!verified.isPresent() || !isChannelActive(user)) {
            user.closeConnection();
            return;
        }
        loginVerifier.storeVerified(username, user.getAddress(), verified.get());
        resumeLogin(user, username, version, profileId);
    }

    private static boolean isChannelActive(User user) {
        Object channel = user.getChannel();
        return channel instanceof Channel && ((Channel) channel).isActive();
    }

    private static Cipher createCipher(int mode, byte[] secret) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/CFB8/NoPadding");
        // In Minecraft the IV equals the shared secret (same 16 bytes for key and IV)
        cipher.init(mode, new SecretKeySpec(secret, "AES"), new IvParameterSpec(secret));
        return cipher;
    }

    /**
     * Re-injects a {@code LOGIN_START} so vanilla completes the login, using
     * {@code receivePacketSilently} to avoid re-interception. The {@code playerUUID}
     * is forwarded for MC >= 1.20.2 clients and is {@code null} on older versions.
     */
    private void resumeLogin(User user, String username, ClientVersion clientVersion, UUID playerUUID) {
        WrapperLoginClientLoginStart resumePacket =
            new WrapperLoginClientLoginStart(clientVersion, username, null, playerUUID);
        user.receivePacketSilently(resumePacket);
    }

    private static String connectionKey(User user) {
        InetSocketAddress addr = user.getAddress();
        return addr.getAddress().getHostAddress() + ":" + addr.getPort();
    }
}
