package fr.xephi.authme.listener;

import com.destroystokyo.paper.event.player.PlayerConnectionCloseEvent;
import com.destroystokyo.paper.profile.PlayerProfile;
import fr.xephi.authme.data.ProxySessionManager;
import fr.xephi.authme.data.TempbanManager;
import fr.xephi.authme.data.auth.PlayerAuth;
import fr.xephi.authme.data.auth.PlayerCache;
import fr.xephi.authme.data.captcha.LoginCaptchaManager;
import fr.xephi.authme.data.captcha.RegistrationCaptchaManager;
import fr.xephi.authme.datasource.DataSource;
import fr.xephi.authme.events.PreJoinDialogEvent;
import fr.xephi.authme.events.PreJoinVerifiedEvent;
import fr.xephi.authme.message.MessageKey;
import fr.xephi.authme.message.Messages;
import fr.xephi.authme.platform.PaperDialogActionKeys;
import fr.xephi.authme.platform.PaperDialogHelper;
import fr.xephi.authme.process.register.RegisterSecondaryArgument;
import fr.xephi.authme.process.register.RegistrationType;
import fr.xephi.authme.security.PasswordSecurity;
import fr.xephi.authme.security.totp.TotpAuthenticator;
import fr.xephi.authme.service.BukkitService;
import fr.xephi.authme.service.CommonService;
import fr.xephi.authme.service.DialogWindowService;
import fr.xephi.authme.service.FloodgateService;
import fr.xephi.authme.service.PendingPremiumCache;
import fr.xephi.authme.service.PendingConnectionRegistry;
import fr.xephi.authme.service.PreJoinDialogService;
import fr.xephi.authme.service.PremiumLoginVerifier;
import fr.xephi.authme.service.SessionService;
import fr.xephi.authme.service.ValidationService;
import fr.xephi.authme.settings.properties.PremiumSettings;
import fr.xephi.authme.settings.properties.RegistrationSettings;
import fr.xephi.authme.settings.properties.RestrictionSettings;
import io.papermc.paper.connection.PlayerConfigurationConnection;
import io.papermc.paper.dialog.Dialog;
import io.papermc.paper.event.connection.configuration.AsyncPlayerConnectionConfigureEvent;
import io.papermc.paper.event.player.PlayerCustomClickEvent;
import net.kyori.adventure.text.serializer.legacy.LegacyComponentSerializer;
import org.bukkit.Bukkit;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerJoinEvent;

import javax.inject.Inject;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.TimeUnit;

/**
 * Handles Paper/Folia dialog flows that happen during the configuration phase.
 *
 * <p>This class owns the connection/session state and the event handlers; dialog eligibility, event
 * dispatch, and the login/registration answer processing live in focused collaborators in this package.
 */
public class PaperDialogFlowListener implements Listener {

    private final ConcurrentMap<Long, CompletableFuture<String>> pendingLoginResponses = new ConcurrentHashMap<>();
    private final ConcurrentMap<Long, CompletableFuture<String>> pendingRegisterResponses = new ConcurrentHashMap<>();
    private final ConcurrentMap<PlayerConfigurationConnection, Long> connectionSessions = new ConcurrentHashMap<>();
    private final Set<Long> processingResponses = ConcurrentHashMap.newKeySet();
    private final Set<Long> rejectedSessions = ConcurrentHashMap.newKeySet();
    private final ConcurrentMap<Long, PreJoinLoginProcessor.FactorChallenge> factorChallenges = new ConcurrentHashMap<>();

    @Inject
    private CommonService commonService;

    @Inject
    private DataSource dataSource;

    @Inject
    private Messages messages;

    @Inject
    private PasswordSecurity passwordSecurity;

    @Inject
    private ValidationService validationService;

    @Inject
    private PlayerCache playerCache;

    @Inject
    private PreJoinDialogService preJoinDialogService;

    @Inject
    private PendingPremiumCache pendingPremiumCache;

    @Inject
    private DialogWindowService dialogWindowService;

    @Inject
    private SessionService sessionService;

    @Inject
    private ProxySessionManager proxySessionManager;

    @Inject
    private PremiumLoginVerifier premiumLoginVerifier;

    @Inject
    private FloodgateService floodgateService;

    @Inject
    private LoginCaptchaManager loginCaptchaManager;

    @Inject
    private RegistrationCaptchaManager registrationCaptchaManager;

    @Inject
    private TempbanManager tempbanManager;

    @Inject
    private BukkitService bukkitService;

    @Inject
    private TotpAuthenticator totpAuthenticator;

    @Inject
    private PendingConnectionRegistry pendingConnectionRegistry;

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onPlayerConfigure(AsyncPlayerConnectionConfigureEvent event) {
        if (!commonService.getProperty(RegistrationSettings.USE_PREJOIN_DIALOG_UI)) {
            return;
        }

        PlayerConfigurationConnection connection = event.getConnection();
        PlayerProfile profile = connection.getProfile();
        UUID playerId = profile.getId();
        String playerName = profile.getName();
        if (playerId == null || playerName == null) {
            return;
        }

        retireSession(connection);

        String normalizedName = playerName.toLowerCase(Locale.ROOT);
        Set<String> unrestrictedNames = commonService.getProperty(RestrictionSettings.UNRESTRICTED_NAMES);
        if (unrestrictedNames.contains(normalizedName)) {
            return;
        }
        if (PreJoinDialogGate.shouldSkipDialogs(normalizedName, connection, playerCache, proxySessionManager,
            sessionService, dataSource, pendingPremiumCache)) {
            return;
        }

        long sessionId = preJoinDialogService.openSession(normalizedName);
        connectionSessions.put(connection, sessionId);
        preJoinDialogService.bindSessionConnection(sessionId, connection.getClientAddress());

        PlayerAuth auth = dataSource.getAuth(normalizedName);
        // Bedrock players (Floodgate) are logged in or registered on join, without a password
        if (auth != null ? floodgateService.canAutoLogin(playerId) : floodgateService.canAutoRegister(playerId)) {
            preJoinDialogService.markSkipPostJoinDialog(sessionId);
            return;
        }
        if (auth != null) {
            if (verifyPremium(connection, sessionId, auth, playerName, playerId)) {
                preJoinDialogService.markSkipPostJoinDialog(sessionId);
                verifyAndAwaitAdmission(connection, sessionId, playerName);
                return;
            }
            handleBlockingLoginDialog(connection, sessionId, playerName);
        } else if (commonService.getProperty(RegistrationSettings.FORCE)) {
            RegistrationType registrationType = commonService.getProperty(RegistrationSettings.REGISTRATION_TYPE);
            RegisterSecondaryArgument secondArg =
                commonService.getProperty(RegistrationSettings.REGISTER_SECOND_ARGUMENT);
            handleBlockingRegisterDialog(connection, sessionId, playerName, PaperDialogHelper.createPreJoinRegisterDialog(
                dialogWindowService.createPreJoinRegisterDialog(playerName, registrationType, secondArg)));
        }
        verifyAndAwaitAdmission(connection, sessionId, playerName);
    }

    @EventHandler(priority = EventPriority.NORMAL)
    public void onPlayerCustomClick(PlayerCustomClickEvent event) {
        if (!(event.getCommonConnection() instanceof PlayerConfigurationConnection connection)) {
            return;
        }

        String playerName = connection.getProfile().getName();
        Long sessionId = connectionSessions.get(connection);
        if (playerName == null || sessionId == null || !preJoinDialogService.isSessionCurrent(sessionId)) {
            return;
        }

        var identifier = event.getIdentifier();
        if (PaperDialogActionKeys.PRE_JOIN_LOGIN_CANCEL.equals(identifier)
            || PaperDialogActionKeys.PRE_JOIN_RECOVERY_CANCEL.equals(identifier)) {
            String kickMessage = commonService.getProperty(RegistrationSettings.PRE_JOIN_LOGIN_CANCEL_KICKS)
                ? messages.retrieveSingle(playerName, MessageKey.DIALOG_LOGIN_CANCELED)
                : null;
            preJoinDialogService.retireSession(sessionId);
            factorChallenges.remove(sessionId);
            PaperDialogSessionSupport.completeResponse(pendingLoginResponses, sessionId, kickMessage);
            return;
        }

        if (PaperDialogActionKeys.PRE_JOIN_LOGIN_RECOVERY.equals(identifier)) {
            loginProcessor().showRecovery(playerName, connection);
            return;
        }

        if (PaperDialogActionKeys.PRE_JOIN_RECOVERY_SUBMIT.equals(identifier)) {
            loginProcessor().submitRecovery(sessionId, playerName, event.getDialogResponseView());
            return;
        }

        if (PaperDialogActionKeys.PRE_JOIN_LOGIN_SUBMIT.equals(identifier)) {
            loginProcessor().processLogin(sessionId, connection, playerName, event.getDialogResponseView());
            return;
        }

        if (PaperDialogActionKeys.PRE_JOIN_TOTP_SUBMIT.equals(identifier)) {
            loginProcessor().processTotp(sessionId, connection, playerName, event.getDialogResponseView());
            return;
        }

        if (PaperDialogActionKeys.PRE_JOIN_REGISTER_SUBMIT.equals(identifier)) {
            registerProcessor().storePendingRegistration(connection, sessionId, playerName,
                event.getDialogResponseView());
            return;
        }

        if (PaperDialogActionKeys.PRE_JOIN_REGISTER_CANCEL.equals(identifier)) {
            String kickMessage = commonService.getProperty(RegistrationSettings.PRE_JOIN_REGISTER_CANCEL_KICKS)
                ? messages.retrieveSingle(playerName, MessageKey.DIALOG_REGISTER_CANCELED)
                : null;
            preJoinDialogService.retireSession(sessionId);
            PaperDialogSessionSupport.completeResponse(pendingRegisterResponses, sessionId, kickMessage);
        }
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPlayerConnectionClose(PlayerConnectionCloseEvent event) {
        // The event only carries a name and profile id, both shared by every connection using that
        // name, so retire by connection instead: the ones that are gone, whichever player they were
        for (PlayerConfigurationConnection connection : connectionSessions.keySet()) {
            if (!connection.isConnected()) {
                retireSession(connection);
            }
        }
        if (Bukkit.getPlayerExact(event.getPlayerName()) == null) {
            proxySessionManager.removeLoginRequest(event.getPlayerName());
        }
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPlayerJoin(PlayerJoinEvent event) {
        // The core continuation consumes its connection-bound session asynchronously. Drop only
        // the Paper handle here, so a completed PLAY connection is not retained by this listener.
        connectionSessions.forEach((connection, sessionId) -> {
            if (event.getPlayer().getName().equalsIgnoreCase(connection.getProfile().getName())
                && Objects.equals(event.getPlayer().getAddress(), connection.getClientAddress())) {
                connectionSessions.remove(connection, sessionId);
                processingResponses.remove(sessionId);
                rejectedSessions.remove(sessionId);
                factorChallenges.remove(sessionId);
            }
        });
    }

    private PreJoinLoginProcessor loginProcessor() {
        return new PreJoinLoginProcessor(messages, loginCaptchaManager, tempbanManager, dataSource,
            passwordSecurity, bukkitService, preJoinDialogService, dialogWindowService, commonService,
            pendingLoginResponses, processingResponses, factorChallenges, totpAuthenticator);
    }

    private PreJoinRegisterProcessor registerProcessor() {
        return new PreJoinRegisterProcessor(commonService, messages, dataSource, validationService,
            registrationCaptchaManager, preJoinDialogService, dialogWindowService, pendingRegisterResponses,
            bukkitService, processingResponses);
    }

    private void retireSession(PlayerConfigurationConnection connection) {
        Long sessionId = connectionSessions.remove(connection);
        if (sessionId != null) {
            processingResponses.remove(sessionId);
            rejectedSessions.remove(sessionId);
            factorChallenges.remove(sessionId);
            PaperDialogSessionSupport.releaseResponse(pendingLoginResponses.remove(sessionId));
            PaperDialogSessionSupport.releaseResponse(pendingRegisterResponses.remove(sessionId));
            preJoinDialogService.retireSession(sessionId);
        }
    }

    private void handleBlockingLoginDialog(PlayerConfigurationConnection connection, long sessionId, String playerName) {
        CompletableFuture<String> loginResponse = new CompletableFuture<>();
        PaperDialogSessionSupport.closeDialogOnCompletion(loginResponse, connection);
        int timeoutSeconds = commonService.getProperty(RestrictionSettings.LOGIN_TIMEOUT);
        if (timeoutSeconds > 0) {
            loginResponse.completeOnTimeout(
                messages.retrieveSingle(playerName, MessageKey.LOGIN_TIMEOUT_ERROR), timeoutSeconds, TimeUnit.SECONDS);
        }
        String normalizedName = playerName.toLowerCase(Locale.ROOT);
        pendingLoginResponses.put(sessionId, loginResponse);
        preJoinDialogService.registerPreJoinFuture(sessionId, loginResponse);

        // Close the race with a proxy auto-login (perform.login) that arrived during the configuration
        // phase between the shouldSkipDialogs() check and now: if a proxy session has been queued,
        // force-login instead of showing the dialog.
        if (proxySessionManager.shouldResumeSession(normalizedName)) {
            ProxySessionManager.ProxyLoginRequest req = proxySessionManager.getLoginRequest(normalizedName);
            if (req != null && (req.verifiedPremiumUuid() == null
                || PreJoinDialogGate.isProxyPremiumRequestValid(normalizedName, req, dataSource, pendingPremiumCache))) {
                preJoinDialogService.approvePreJoinForceLogin(normalizedName);
            }
        }

        if (!loginResponse.isDone()) {
            if (PreJoinDialogEventBridge.shouldShowDialog(PreJoinDialogEvent.DialogType.LOGIN, playerName,
                connection, bukkitService)) {
                connection.getAudience().showDialog(
                    PaperDialogHelper.createPreJoinLoginDialog(dialogWindowService.createPreJoinLoginDialog(playerName)));
            } else {
                // Skipping the dialog must not authenticate the player: the normal post-join flow applies.
                loginResponse.complete(null);
            }
        }
        String kickMessage = loginResponse.join();
        pendingLoginResponses.remove(sessionId);
        preJoinDialogService.unregisterPreJoinFuture(sessionId);

        if (kickMessage != null) {
            rejectedSessions.add(sessionId);
            connection.disconnect(LegacyComponentSerializer.legacySection().deserialize(kickMessage));
        }
    }

    private void handleBlockingRegisterDialog(PlayerConfigurationConnection connection, long sessionId,
                                              String playerName, Dialog dialog) {
        CompletableFuture<String> registerResponse = new CompletableFuture<>();
        PaperDialogSessionSupport.closeDialogOnCompletion(registerResponse, connection);
        int timeoutSeconds = commonService.getProperty(RestrictionSettings.REGISTER_TIMEOUT);
        if (timeoutSeconds > 0) {
            registerResponse.completeOnTimeout(
                messages.retrieveSingle(playerName, MessageKey.LOGIN_TIMEOUT_ERROR), timeoutSeconds, TimeUnit.SECONDS);
        }
        pendingRegisterResponses.put(sessionId, registerResponse);

        if (PreJoinDialogEventBridge.shouldShowDialog(PreJoinDialogEvent.DialogType.REGISTER, playerName,
            connection, bukkitService)) {
            connection.getAudience().showDialog(dialog);
        } else {
            // Skipping the dialog must not authenticate the player: the normal post-join flow applies.
            registerResponse.complete(null);
        }
        String kickMessage = registerResponse.join();
        pendingRegisterResponses.remove(sessionId);

        if (kickMessage != null) {
            rejectedSessions.add(sessionId);
            connection.disconnect(LegacyComponentSerializer.legacySection().deserialize(kickMessage));
        }
    }

    private boolean verifyPremium(PlayerConfigurationConnection connection, long sessionId, PlayerAuth auth,
                                  String playerName, UUID playerId) {
        if (!commonService.getProperty(PremiumSettings.ENABLE_PREMIUM)) return false;
        UUID verified = premiumLoginVerifier.getVerifiedUuid(playerName, connection.getClientAddress());
        boolean cachedHandshake = verified != null;
        if (verified == null && playerId != null && playerId.version() == 4) verified = playerId;
        if (verified == null) return false;
        UUID candidate = auth.isPremium() ? auth.getPremiumUuid() : pendingPremiumCache.getPendingUuid(playerName);
        if (!verified.equals(candidate) || !current(connection, sessionId)) return false;
        if (cachedHandshake && !verified.equals(premiumLoginVerifier.consumeVerifiedUuid(
            playerName, connection.getClientAddress()))) return false;
        // Bind the already checked handshake to this session before a long admission task can
        // outlive the verifier's short cache TTL. Never refresh a name-keyed verification.
        return preJoinDialogService.verifyPremium(sessionId, auth, verified, !auth.isPremium());
    }

    private boolean current(PlayerConfigurationConnection connection, long sessionId) {
        return connection.isConnected() && Objects.equals(connectionSessions.get(connection), sessionId)
            && preJoinDialogService.isSessionCurrent(sessionId) && !rejectedSessions.contains(sessionId);
    }

    private void verifyAndAwaitAdmission(PlayerConfigurationConnection connection, long sessionId, String name) {
        String normalized = name.toLowerCase(Locale.ROOT);
        String failed = messages.retrieveSingle(name, MessageKey.ERROR);
        String timeout = messages.retrieveSingle(name, MessageKey.LOGIN_TIMEOUT_ERROR);
        try {
            // The administrative/proxy command already authorized this exact waiting session.
            // It bypasses credentials, not extension admission tasks such as required packs.
            if (preJoinDialogService.peekSession(sessionId).forceLogin()
                && !preJoinDialogService.verifyForceLogin(sessionId, dataSource.getAuth(normalized))) {
                connection.disconnect(LegacyComponentSerializer.legacySection().deserialize(failed));
                return;
            }
            PreJoinDialogService.Verification proof = preJoinDialogService.verification(sessionId);
            if (proof == null) return; // A cancelled, recovery or legacy fallback flow has no verification event.
            if (!current(connection, sessionId) || !proof.matchesAccount(dataSource.getAuth(normalized))) {
                connection.disconnect(LegacyComponentSerializer.legacySection().deserialize(failed));
                return;
            }
            var address = connection.getClientAddress();
            if (!validationService.fulfillsNameRestrictions(name, address == null ? null : address.getAddress())) {
                connection.disconnect(LegacyComponentSerializer.legacySection().deserialize(
                    messages.retrieveSingle(name, MessageKey.NOT_OWNER_ERROR)));
                return;
            }
            long seconds = Math.max(1, Math.min(1800, commonService.getProperty(RegistrationSettings.PRE_JOIN_ADMISSION_TIMEOUT)));
            long claimTtl = TimeUnit.SECONDS.toMillis(seconds + 60);
            if (!pendingConnectionRegistry.renewClaim(name, connection, claimTtl)) {
                connection.disconnect(LegacyComponentSerializer.legacySection().deserialize(failed));
                return;
            }
            PreJoinVerifiedEvent verified = new PreJoinVerifiedEvent(name, connection.getProfile().getId(),
                address == null ? null : address.getAddress(), sessionId, proof.method(), connection);
            bukkitService.callEvent(verified);
            String rejection = PreJoinAdmissionTasks.await(verified, Duration.ofSeconds(seconds),
                () -> current(connection, sessionId) && pendingConnectionRegistry.holdsClaim(name, connection), failed, timeout);
            // Account reads stay on this asynchronous configure thread, outside the per-tick task wait.
            if (rejection == null && (!current(connection, sessionId)
                || !proof.matchesAccount(dataSource.getAuth(normalized)))) rejection = failed;
            if (rejection == null && proof.pendingEnrollment()) {
                UUID candidate = pendingPremiumCache.getPendingUuid(name);
                if (candidate != null && !candidate.equals(proof.premiumUuid())) rejection = failed;
            }
            if (rejection == null && !pendingConnectionRegistry.renewClaim(name, connection, claimTtl)) rejection = failed;
            if (rejection != null) {
                connection.disconnect(LegacyComponentSerializer.legacySection().deserialize(rejection));
            } else {
                verified.approveAdmission();
            }
        } catch (RuntimeException | LinkageError failure) {
            connection.disconnect(LegacyComponentSerializer.legacySection().deserialize(failed));
        }
    }
}
