package fr.xephi.authme.listener;

import fr.xephi.authme.data.TempbanManager;
import fr.xephi.authme.data.auth.PlayerAuth;
import fr.xephi.authme.data.captcha.LoginCaptchaManager;
import fr.xephi.authme.datasource.DataSource;
import fr.xephi.authme.message.MessageKey;
import fr.xephi.authme.message.Messages;
import fr.xephi.authme.platform.DialogInputSpec;
import fr.xephi.authme.platform.DialogWindowSpec;
import fr.xephi.authme.platform.PaperDialogHelper;
import fr.xephi.authme.security.PasswordSecurity;
import fr.xephi.authme.security.crypts.HashedPassword;
import fr.xephi.authme.security.totp.TotpAuthenticator;
import fr.xephi.authme.service.BukkitService;
import fr.xephi.authme.service.CommonService;
import fr.xephi.authme.service.DialogWindowService;
import fr.xephi.authme.service.PreJoinDialogService;
import fr.xephi.authme.settings.properties.RegistrationSettings;
import io.papermc.paper.connection.PlayerConfigurationConnection;
import io.papermc.paper.dialog.DialogResponseView;

import java.net.InetSocketAddress;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentMap;

/** Password and second-factor checks belong to the same current configuration session. */
final class PreJoinLoginProcessor {
    private final Messages messages;
    private final LoginCaptchaManager loginCaptchaManager;
    private final TempbanManager tempbanManager;
    private final DataSource dataSource;
    private final PasswordSecurity passwordSecurity;
    private final BukkitService bukkitService;
    private final PreJoinDialogService sessions;
    private final DialogWindowService dialogWindowService;
    private final CommonService commonService;
    private final ConcurrentMap<Long, CompletableFuture<String>> pending;
    private final Set<Long> processing;
    private final ConcurrentMap<Long, FactorChallenge> factors;
    private final TotpAuthenticator totp;

    PreJoinLoginProcessor(Messages messages, LoginCaptchaManager loginCaptchaManager, TempbanManager tempbanManager,
                          DataSource dataSource, PasswordSecurity passwordSecurity, BukkitService bukkitService,
                          PreJoinDialogService sessions, DialogWindowService dialogWindowService,
                          CommonService commonService, ConcurrentMap<Long, CompletableFuture<String>> pending,
                          Set<Long> processing, ConcurrentMap<Long, FactorChallenge> factors, TotpAuthenticator totp) {
        this.messages = messages;
        this.loginCaptchaManager = loginCaptchaManager;
        this.tempbanManager = tempbanManager;
        this.dataSource = dataSource;
        this.passwordSecurity = passwordSecurity;
        this.bukkitService = bukkitService;
        this.sessions = sessions;
        this.dialogWindowService = dialogWindowService;
        this.commonService = commonService;
        this.pending = pending;
        this.processing = processing;
        this.factors = factors;
        this.totp = totp;
    }

    void processLogin(long id, PlayerConfigurationConnection connection, String name, DialogResponseView view) {
        String password = view == null ? null : view.getText("password");
        if (!active(id, connection) || factors.containsKey(id) || !processing.add(id)) return;
        if (password == null || password.isBlank()) {
            complete(id, name, MessageKey.LOGIN_TIMEOUT_ERROR);
            processing.remove(id);
            return;
        }
        String normalized = name.toLowerCase(Locale.ROOT);
        String ip = ip(connection);
        if (loginCaptchaManager.isCaptchaRequired(normalized) || ip != null && tempbanManager.shouldTempban(ip)) {
            // Legacy postjoin fallback is not a verified prejoin result.
            PaperDialogSessionSupport.completeResponse(pending, id, null);
            processing.remove(id);
            return;
        }
        bukkitService.runTaskAsynchronously(() -> {
            try {
                if (!active(id, connection)) return;
                PlayerAuth account = dataSource.getAuth(normalized);
                if (account == null) { complete(id, name, MessageKey.UNKNOWN_USER); return; }
                PlayerAuth checkedAccount = snapshot(account);
                loginCaptchaManager.increaseLoginFailureCount(normalized);
                if (ip != null) tempbanManager.increaseCount(ip, normalized);
                if (!passwordSecurity.comparePassword(password, checkedAccount.getPassword(), name)) {
                    complete(id, name, MessageKey.WRONG_PASSWORD);
                    return;
                }
                if (!active(id, connection)) return;
                if (checkedAccount.getTotpKey() != null && !checkedAccount.getTotpKey().isBlank()) {
                    factors.put(id, new FactorChallenge(checkedAccount));
                    showTotp(connection, name, null);
                    return;
                }
                sessions.storePendingLoginPassword(id, password);
                if (!sessions.verifyPassword(id, checkedAccount, false)) { complete(id, name, MessageKey.ERROR); return; }
                loginCaptchaManager.resetLoginFailureCount(normalized);
                if (ip != null) tempbanManager.resetCount(ip, normalized);
                PaperDialogSessionSupport.completeResponse(pending, id, null);
            } catch (RuntimeException | LinkageError failure) {
                complete(id, name, MessageKey.ERROR);
            } finally {
                processing.remove(id);
            }
        });
    }

    void processTotp(long id, PlayerConfigurationConnection connection, String name, DialogResponseView view) {
        String code = view == null ? null : view.getText("code");
        if (!active(id, connection) || !factors.containsKey(id) || !processing.add(id)) return;
        bukkitService.runTaskAsynchronously(() -> {
            try {
                if (!active(id, connection)) return;
                FactorChallenge challenge = factors.get(id);
                PlayerAuth account = dataSource.getAuth(name.toLowerCase(Locale.ROOT));
                if (challenge == null || !challenge.matches(account) || totp == null) {
                    complete(id, name, MessageKey.ERROR);
                    return;
                }
                String ip = ip(connection);
                if (ip != null && tempbanManager.shouldTempban(ip)) {
                    complete(id, name, MessageKey.TEMPBAN_MAX_LOGINS);
                    return;
                }
                if (ip != null) tempbanManager.increaseCount(ip, name.toLowerCase(Locale.ROOT));
                if (code == null || !totp.checkCode(challenge.account, code)) {
                    if (active(id, connection)) showTotp(connection, name,
                        messages.retrieveSingle(name, MessageKey.TWO_FACTOR_INVALID_CODE));
                    return;
                }
                if (!active(id, connection) || !sessions.verifyPassword(id, challenge.account, true)) {
                    complete(id, name, MessageKey.ERROR);
                    return;
                }
                factors.remove(id, challenge);
                loginCaptchaManager.resetLoginFailureCount(name.toLowerCase(Locale.ROOT));
                if (ip != null) tempbanManager.resetCount(ip, name.toLowerCase(Locale.ROOT));
                PaperDialogSessionSupport.completeResponse(pending, id, null);
            } catch (RuntimeException | LinkageError failure) {
                complete(id, name, MessageKey.ERROR);
            } finally {
                processing.remove(id);
            }
        });
    }

    private boolean active(long id, PlayerConfigurationConnection connection) {
        CompletableFuture<String> response = pending.get(id);
        return connection.isConnected() && response != null && !response.isDone() && sessions.isSessionCurrent(id);
    }

    private void showTotp(PlayerConfigurationConnection connection, String name, String error) {
        DialogWindowSpec spec = new DialogWindowSpec(messages.retrieveSingle(name, MessageKey.DIALOG_TWO_FACTOR_TITLE),
            List.of(new DialogInputSpec("code", messages.retrieveSingle(name, MessageKey.DIALOG_TWO_FACTOR_CODE), 6)),
            messages.retrieveSingle(name, MessageKey.DIALOG_TWO_FACTOR_BUTTON),
            messages.retrieveSingle(name, MessageKey.DIALOG_CANCEL_BUTTON), true, false, null,
            error == null ? messages.retrieveSingle(name, MessageKey.DIALOG_TWO_FACTOR_BODY) : error, false);
        connection.getAudience().showDialog(PaperDialogHelper.createPreJoinTotpDialog(spec));
    }

    private void complete(long id, String name, MessageKey key) {
        PaperDialogSessionSupport.completeResponse(pending, id, messages.retrieveSingle(name, key));
    }

    private static String ip(PlayerConfigurationConnection connection) {
        InetSocketAddress address = connection.getClientAddress();
        return address == null || address.getAddress() == null ? null : address.getAddress().getHostAddress();
    }

    void showRecovery(String name, PlayerConfigurationConnection connection) {
        connection.getAudience().showDialog(PaperDialogHelper.createPreJoinRecoveryDialog(
            dialogWindowService.createPreJoinRecoveryDialog(name)));
    }

    void submitRecovery(long id, String name, DialogResponseView view) {
        String email = view == null ? null : view.getText("email");
        if (email == null || email.isBlank()) {
            String kick = commonService.getProperty(RegistrationSettings.PRE_JOIN_LOGIN_CANCEL_KICKS)
                ? messages.retrieveSingle(name, MessageKey.DIALOG_LOGIN_CANCELED) : null;
            PaperDialogSessionSupport.completeResponse(pending, id, kick);
            return;
        }
        sessions.storePendingRecoveryEmail(id, email);
        PaperDialogSessionSupport.completeResponse(pending, id, null);
    }

    static final class FactorChallenge {
        private final PlayerAuth account;
        private final String hash;
        private final String salt;
        private final String key;
        FactorChallenge(PlayerAuth account) {
            this.account = account;
            HashedPassword password = account.getPassword();
            hash = password.getHash();
            salt = password.getSalt();
            key = account.getTotpKey();
        }
        boolean matches(PlayerAuth account) {
            return account != null && Objects.equals(hash, account.getPassword().getHash())
                && Objects.equals(salt, account.getPassword().getSalt()) && Objects.equals(key, account.getTotpKey());
        }
    }
    private static PlayerAuth snapshot(PlayerAuth account) {
        // A data source may return a shared mutable object. The proof must describe the exact
        // credentials that were checked, even if an administrator changes them during hashing.
        return PlayerAuth.builder().name(account.getNickname()).password(account.getPassword())
            .totpKey(account.getTotpKey()).registrationDate(account.getRegistrationDate()).build();
    }
}
