package fr.xephi.authme.service;

import fr.xephi.authme.ConsoleLogger;
import fr.xephi.authme.output.ConsoleLoggerFactory;

import javax.crypto.Cipher;
import javax.inject.Inject;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.net.InetSocketAddress;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * Performs cryptographic premium session verification.
 *
 * <p>Generates a per-server RSA key pair and drives an EncryptionRequest / EncryptionResponse
 * handshake with connecting clients so that the backend can independently verify premium identity
 * via Mojang's {@code hasJoined} session endpoint — without relying on the proxy.</p>
 *
 * <p>Thread-safety: all state is held in concurrent maps; RSA operations use a
 * per-call {@link Cipher} instance.</p>
 */
public class PremiumLoginVerifier {

    private static final long VERIFIED_TTL_MS = 60_000L;
    private static final long PENDING_TTL_MS = 30_000L;
    private static final long SWEEP_INTERVAL_MS = 1_000L;

    private final ConsoleLogger logger = ConsoleLoggerFactory.get(PremiumLoginVerifier.class);

    private final KeyPair rsaKeyPair;
    private final SecureRandom secureRandom;
    private final MojangApiService mojangApiService;
    private final BukkitService bukkitService;
    private final LongSupplier clock;

    /** Keyed by connection address (ip:port). */
    private final ConcurrentHashMap<String, PendingVerification> pending = new ConcurrentHashMap<>();
    private volatile long lastSweepMillis;
    /** A username is not proof: grants belong to one exact client socket including its ephemeral port. */
    private final ConcurrentHashMap<VerificationKey, VerifiedSession> verified = new ConcurrentHashMap<>();

    @Inject
    PremiumLoginVerifier(MojangApiService mojangApiService, BukkitService bukkitService) {
        this(mojangApiService, bukkitService, System::currentTimeMillis);
    }

    PremiumLoginVerifier(MojangApiService mojangApiService, BukkitService bukkitService, LongSupplier clock) {
        this.mojangApiService = mojangApiService;
        this.bukkitService = bukkitService;
        this.clock = Objects.requireNonNull(clock, "clock");
        this.secureRandom = new SecureRandom();
        try {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
            gen.initialize(1024, secureRandom);
            this.rsaKeyPair = gen.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("RSA algorithm not available", e);
        }
    }

    /** Returns the server's RSA public key to embed in the EncryptionRequest packet. */
    public PublicKey getPublicKey() {
        return rsaKeyPair.getPublic();
    }

    /**
     * Begins a verification handshake for the given connection.
     *
     * @param playerUUID the UUID from the LOGIN_START packet (null on older protocol versions)
     * @return a freshly generated 4-byte verify token to embed in the EncryptionRequest
     */
    public byte[] startVerification(String connectionKey, String username, UUID playerUUID) {
        evictStalePendingEntries();
        verified.remove(new VerificationKey(username, connectionKey));
        byte[] verifyToken = new byte[4];
        secureRandom.nextBytes(verifyToken);
        pending.put(connectionKey, new PendingVerification(username, playerUUID, verifyToken, clock.getAsLong()));
        return verifyToken;
    }

    private void evictStalePendingEntries() {
        long now = clock.getAsLong();
        // At most one full scan per interval: a handshake flood must not cost O(n) per connection.
        if (now - lastSweepMillis < SWEEP_INTERVAL_MS) {
            return;
        }
        lastSweepMillis = now;
        pending.entrySet().removeIf(e -> now - e.getValue().startedAt() > PENDING_TTL_MS);
        verified.entrySet().removeIf(e -> now > e.getValue().expiresAt);
    }

    /** Returns true if an in-flight verification exists for this connection. */
    public boolean hasPending(String connectionKey) {
        return pending.containsKey(connectionKey);
    }

    /** Returns the username associated with the pending verification, or {@code null}. */
    public String getPendingUsername(String connectionKey) {
        PendingVerification pend = pending.get(connectionKey);
        return pend != null ? pend.username() : null;
    }

    /** Returns the player UUID from the pending LOGIN_START packet, or {@code null}. */
    public UUID getPendingPlayerUUID(String connectionKey) {
        PendingVerification pend = pending.get(connectionKey);
        return pend != null ? pend.playerUUID() : null;
    }

    /** Removes the pending verification for the given connection. */
    public void cleanupPending(String connectionKey) {
        pending.remove(connectionKey);
    }

    /**
     * Decrypts a byte array using the server's RSA private key.
     * Used by the packet listener to decrypt the shared secret before setting up Netty
     * encryption, independently from the async Mojang check.
     */
    public byte[] decryptData(byte[] encrypted) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.DECRYPT_MODE, rsaKeyPair.getPrivate());
        return cipher.doFinal(encrypted);
    }

    /**
     * Completes a verification handshake: validates the verify token and calls Mojang's
     * {@code hasJoined} endpoint asynchronously.
     *
     * <p>The caller is responsible for RSA-decrypting {@code sharedSecret} before calling
     * this method (so that the Netty AES handlers can be installed synchronously on the
     * event-loop thread before this async operation starts).</p>
     *
     * @param connectionKey   key used in {@link #startVerification}
     * @param sharedSecret    already RSA-decrypted AES shared secret from the client
     * @param encVerifyToken  RSA-encrypted verify token from the client
     * @return a future resolving to the Mojang UUID on success, or empty on any failure
     */
    public CompletableFuture<Optional<UUID>> completeVerification(
            String connectionKey, byte[] sharedSecret, byte[] encVerifyToken) {
        PendingVerification pend = pending.remove(connectionKey);
        if (pend == null || clock.getAsLong() - pend.startedAt() > PENDING_TTL_MS) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
        CompletableFuture<Optional<UUID>> future = new CompletableFuture<>();
        bukkitService.runTaskAsynchronously(() -> {
            try {
                byte[] decryptedToken = decryptData(encVerifyToken);

                if (!Arrays.equals(decryptedToken, pend.verifyToken())) {
                    logger.warning("Verify token mismatch during premium verification for '" + pend.username() + "'");
                    future.complete(Optional.empty());
                    return;
                }

                String serverHash = computeServerHash(sharedSecret);
                future.complete(mojangApiService.hasJoined(pend.username(), serverHash));

            } catch (Exception e) {
                logger.warning("Premium session verification failed for '" + pend.username() + "': " + e.getMessage());
                future.complete(Optional.empty());
            }
        });
        return future;
    }

    /**
     * Stores a successfully verified Mojang UUID for exactly the connection that completed the handshake.
     * The address is the real client IP and ephemeral port, matching Bukkit Player#getAddress and Paper
     * PlayerConfigurationConnection#getClientAddress in direct-connection verification mode.
     */
    public void storeVerified(String username, InetSocketAddress address, UUID mojangUuid) {
        VerificationKey key = key(username, address);
        if (key == null) {
            throw new IllegalArgumentException("Premium verification requires a resolved client socket address");
        }
        evictStalePendingEntries();
        verified.put(key, new VerifiedSession(Objects.requireNonNull(mojangUuid, "mojangUuid"),
            clock.getAsLong() + VERIFIED_TTL_MS));
    }

    /**
     * Returns the Mojang-confirmed UUID for the given username if a valid (non-expired) verified
     * session exists, or {@code null} otherwise.
     */
    public UUID getVerifiedUuid(String username, InetSocketAddress address) {
        VerificationKey key = key(username, address);
        VerifiedSession session = key == null ? null : verified.get(key);
        if (session == null) return null;
        if (clock.getAsLong() > session.expiresAt) {
            verified.remove(key, session);
            return null;
        }
        return session.uuid;
    }

    /**
     * Same as {@link #getVerifiedUuid}, but also removes the verification.
     */
    public UUID consumeVerifiedUuid(String username, InetSocketAddress address) {
        VerificationKey key = key(username, address);
        VerifiedSession session = key == null ? null : verified.remove(key);
        return session == null || clock.getAsLong() > session.expiresAt ? null : session.uuid;
    }

    /**
     * Discards the verification stored for the given username, if any.
     *
     * @param username the username whose verification should be discarded
     */
    public void removeVerified(String username) {
        String normalized = username.toLowerCase(Locale.ROOT);
        verified.keySet().removeIf(key -> key.name.equals(normalized));
    }

    /** Ordinary disconnect/logout cleanup must not erase a different same-name connection's proof. */
    public void removeVerified(String username, InetSocketAddress address) {
        VerificationKey key = key(username, address);
        if (key != null) verified.remove(key);
    }

    private static VerificationKey key(String username, InetSocketAddress address) {
        if (username == null || address == null || address.getAddress() == null || address.getPort() <= 0) return null;
        return new VerificationKey(username, address.getAddress().getHostAddress() + ":" + address.getPort());
    }

    private static final class VerificationKey {
        private final String name;
        private final String socket;
        VerificationKey(String name, String socket) {
            this.name = Objects.requireNonNull(name, "name").toLowerCase(Locale.ROOT);
            this.socket = Objects.requireNonNull(socket, "socket");
        }
        @Override public boolean equals(Object other) {
            if (!(other instanceof VerificationKey)) return false;
            VerificationKey that = (VerificationKey) other;
            return name.equals(that.name) && socket.equals(that.socket);
        }
        @Override public int hashCode() { return Objects.hash(name, socket); }
    }

    private static final class VerifiedSession {
        private final UUID uuid;
        private final long expiresAt;
        VerifiedSession(UUID uuid, long expiresAt) { this.uuid = uuid; this.expiresAt = expiresAt; }
    }

    private String computeServerHash(byte[] sharedSecret) throws NoSuchAlgorithmException {
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        sha1.update("".getBytes(StandardCharsets.ISO_8859_1)); // empty server ID (MC 1.7+)
        sha1.update(sharedSecret);
        sha1.update(rsaKeyPair.getPublic().getEncoded());
        // Minecraft uses two's-complement BigInteger hex (may have leading minus sign)
        return new BigInteger(sha1.digest()).toString(16);
    }

    // ---------------------------------------------------------------------------
    // Internal record types
    // ---------------------------------------------------------------------------

    static final class PendingVerification {
        private final String username;
        private final UUID playerUUID;
        private final byte[] verifyToken;
        private final long startedAt;

        PendingVerification(String username, UUID playerUUID, byte[] verifyToken, long startedAt) {
            this.username = Objects.requireNonNull(username, "username");
            this.verifyToken = Objects.requireNonNull(verifyToken, "verifyToken");
            this.playerUUID = playerUUID;
            this.startedAt = startedAt;
        }

        String username() { return username; }
        UUID playerUUID() { return playerUUID; }
        byte[] verifyToken() { return verifyToken; }
        long startedAt() { return startedAt; }
    }
}
