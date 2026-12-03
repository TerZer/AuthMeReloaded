package fr.xephi.authme.service;

import fr.xephi.authme.data.auth.PlayerAuth;
import fr.xephi.authme.events.PreJoinVerifiedEvent.AuthenticationMethod;
import fr.xephi.authme.security.crypts.HashedPassword;

import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.net.SocketAddress;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * Stores transient dialog state between Paper/Folia's configuration phase and the actual join.
 * <p>
 * State belongs to a session opened for one configuration-phase connection, never to a player name
 * or profile id: those are shared by every connection authenticating as the same player on an
 * offline-mode server, so a later connection could otherwise consume or wipe the state of the one
 * that is still authenticating.
 */
public class PreJoinDialogService {

    private final AtomicLong nextSessionId = new AtomicLong();
    private final Map<String, Long> sessionByName = new ConcurrentHashMap<>();
    private final Map<Long, DialogSession> sessions = new ConcurrentHashMap<>();

    /**
     * Opens a session for a connection entering the configuration phase, dropping the state of any
     * earlier session for that name so it can never be inherited.
     *
     * @param normalizedName the player name in lowercase
     * @return the id identifying this session in every other call
     */
    public long openSession(String normalizedName) {
        long sessionId = nextSessionId.incrementAndGet();
        sessions.put(sessionId, new DialogSession(normalizedName));

        Long previousId = sessionByName.put(normalizedName, sessionId);
        if (previousId != null) {
            release(sessions.remove(previousId));
        }
        return sessionId;
    }

    public void retireSession(long sessionId) {
        DialogSession session = sessions.remove(sessionId);
        if (session != null) {
            sessionByName.remove(session.name, sessionId);
            release(session);
        }
    }

    /**
     * Consumes everything the player's session holds, at once so that nothing can be left half-read.
     *
     * @param normalizedName the player name in lowercase
     * @return the pending state, or {@link PendingDialogState#NONE} if the player has no session
     */
    public PendingDialogState consumeSession(String normalizedName) {
        Long sessionId = sessionByName.remove(normalizedName);
        DialogSession session = sessionId == null ? null : sessions.remove(sessionId);
        return session == null ? PendingDialogState.NONE : new PendingDialogState(session.loginPassword,
            session.recoveryEmail, session.registration, session.skipPostJoinDialog, session.forceLogin,
            session.kickMessage, session.verification);
    }

    /** Binds the native session to the connection's client address including its ephemeral port. */
    public boolean bindSessionConnection(long sessionId, SocketAddress address) {
        DialogSession session = currentSession(sessionId);
        if (session == null || address == null) {
            return false;
        }
        synchronized (session) {
            if (session.connectionAddress != null && !session.connectionAddress.equals(address)) {
                return false;
            }
            session.connectionAddress = address;
        }
        return isSessionCurrent(sessionId);
    }

    /**
     * Consumes only the session belonging to this native player connection. A stale connection cannot
     * consume the proof of another connection using the same offline name/UUID, or erase its state.
     */
    public PendingDialogState consumeSession(String normalizedName, SocketAddress address) {
        Long sessionId = sessionByName.get(normalizedName);
        DialogSession session = sessionId == null ? null : sessions.get(sessionId);
        if (session == null || (session.connectionAddress != null && !session.connectionAddress.equals(address))
            || (session.verification != null && session.connectionAddress == null)
            || !sessionByName.remove(normalizedName, sessionId) || !sessions.remove(sessionId, session)) {
            return PendingDialogState.NONE;
        }
        return new PendingDialogState(session.loginPassword, session.recoveryEmail, session.registration,
            session.skipPostJoinDialog, session.forceLogin, session.kickMessage, session.verification);
    }

    /** Whether the exact native session still owns its name; an older connection cannot inherit a newer proof. */
    public boolean isSessionCurrent(long sessionId) {
        return currentSession(sessionId) != null;
    }

    /** Native platform inspection without consuming the continuation that the join process needs. */
    public PendingDialogState peekSession(long sessionId) {
        DialogSession session = currentSession(sessionId);
        return session == null ? PendingDialogState.NONE : new PendingDialogState(session.loginPassword,
            session.recoveryEmail, session.registration, session.skipPostJoinDialog, session.forceLogin,
            session.kickMessage, session.verification);
    }

    /** Binds a completed native password/factor check and drops the staged plaintext password. */
    public boolean verifyPassword(long sessionId, PlayerAuth account, boolean totpChecked) {
        DialogSession session = currentSession(sessionId);
        if (session == null || !matchesName(session, account)
            || account.getPassword() == null || (account.getTotpKey() != null && !totpChecked)) {
            return false;
        }
        session.verification = new Verification(account.getTotpKey() == null
            ? AuthenticationMethod.PASSWORD : AuthenticationMethod.PASSWORD_TOTP, account, null);
        session.loginPassword = null;
        return isSessionCurrent(sessionId);
    }

    /** Binds an already authorized force-login to the same current connection and account. */
    public boolean verifyForceLogin(long sessionId, PlayerAuth account) {
        DialogSession session = currentSession(sessionId);
        if (session == null || !session.forceLogin || !matchesName(session, account)) {
            return false;
        }
        session.verification = new Verification(AuthenticationMethod.FORCE_LOGIN, account, null);
        session.loginPassword = null;
        session.recoveryEmail = null;
        session.registration = null;
        session.skipPostJoinDialog = true;
        return isSessionCurrent(sessionId);
    }

    /** Binds cryptographic premium evidence to this account and session, independent of the verifier cache TTL. */
    public boolean verifyPremium(long sessionId, PlayerAuth account, UUID verifiedUuid, boolean pendingEnrollment) {
        DialogSession session = currentSession(sessionId);
        if (session == null || !matchesName(session, account) || verifiedUuid == null
            || (pendingEnrollment ? account.isPremium()
                : !account.isPremium() || !verifiedUuid.equals(account.getPremiumUuid()))) {
            return false;
        }
        session.verification = new Verification(pendingEnrollment
            ? AuthenticationMethod.PREMIUM_ENROLLMENT : AuthenticationMethod.PREMIUM, account, verifiedUuid);
        session.skipPostJoinDialog = true;
        session.loginPassword = null;
        return isSessionCurrent(sessionId);
    }

    /** Marks native validation of staged registration details; persistence and legacy Player policies remain postjoin. */
    public boolean verifyRegistration(long sessionId) {
        DialogSession session = currentSession(sessionId);
        if (session == null || session.registration == null) {
            return false;
        }
        session.verification = new Verification(AuthenticationMethod.REGISTRATION, null, null);
        return isSessionCurrent(sessionId);
    }

    /** Returns only the opaque verification state of the exact current session. */
    public Verification verification(long sessionId) {
        DialogSession session = currentSession(sessionId);
        return session == null ? null : session.verification;
    }

    private DialogSession currentSession(long sessionId) {
        DialogSession session = sessions.get(sessionId);
        return session != null && Long.valueOf(sessionId).equals(sessionByName.get(session.name)) ? session : null;
    }

    private static boolean matchesName(DialogSession session, PlayerAuth account) {
        return account != null && session.name.equals(account.getNickname().toLowerCase(Locale.ROOT));
    }

    private static void release(DialogSession session) {
        if (session != null && session.future != null) {
            session.future.complete(null);
        }
    }

    public void storePendingLoginPassword(long sessionId, String password) {
        withSession(sessionId, session -> session.loginPassword = password);
    }

    public void storePendingRecoveryEmail(long sessionId, String email) {
        withSession(sessionId, session -> session.recoveryEmail = email);
    }

    public void storePendingPasswordRegistration(long sessionId, String password, String email) {
        withSession(sessionId, session -> session.registration = new PendingRegistration(password, email, false));
    }

    public void storePendingEmailRegistration(long sessionId, String email) {
        withSession(sessionId, session -> session.registration = new PendingRegistration(email, null, true));
    }

    public void markSkipPostJoinDialog(long sessionId) {
        withSession(sessionId, session -> session.skipPostJoinDialog = true);
    }

    public void storePendingKickMessage(long sessionId, String message) {
        withSession(sessionId, session -> session.kickMessage = message);
    }

    /**
     * Registers the blocking {@link CompletableFuture} used by the pre-join dialog so that
     * {@link #approvePreJoinForceLogin} can resolve it from outside the event handler thread.
     *
     * @param sessionId the session waiting on the dialog
     * @param future the future that blocks the configuration-phase thread
     */
    public void registerPreJoinFuture(long sessionId, CompletableFuture<String> future) {
        withSession(sessionId, session -> session.future = future);
    }

    public void unregisterPreJoinFuture(long sessionId) {
        withSession(sessionId, session -> session.future = null);
    }

    /** Applies a state change to a session that is still open, ignoring sessions already retired. */
    private void withSession(long sessionId, Consumer<DialogSession> action) {
        DialogSession session = sessions.get(sessionId);
        if (session != null) {
            action.accept(session);
        }
    }

    /**
     * Approves a force-login for a player currently blocked in the pre-join dialog, letting him
     * proceed to the play state where the force-login is performed. Resolved by name because a proxy
     * or the console only knows the name; unambiguous because a name has at most one session.
     *
     * @param normalizedName the player name in lowercase
     * @return {@code true} if the player was in the pre-join dialog and the approval was registered
     */
    public boolean approvePreJoinForceLogin(String normalizedName) {
        Long sessionId = sessionByName.get(normalizedName);
        DialogSession session = sessionId == null ? null : sessions.get(sessionId);
        CompletableFuture<String> future = session == null ? null : session.future;
        if (future == null || future.isDone() || !isSessionCurrent(sessionId)) {
            return false;
        }

        synchronized (session) {
            if (session.future != future || future.isDone() || !isSessionCurrent(sessionId)) {
                return false;
            }
            session.forceLogin = true;
            if (future.complete(null)) return true;
            session.forceLogin = false;
            return false;
        }
    }

    private static final class DialogSession {

        private final String name;

        // Written on the configuration-phase thread, read on the join thread
        private volatile String loginPassword;
        private volatile String recoveryEmail;
        private volatile PendingRegistration registration;
        private volatile boolean skipPostJoinDialog;
        private volatile boolean forceLogin;
        private volatile String kickMessage;
        private volatile CompletableFuture<String> future;
        private volatile Verification verification;
        private volatile SocketAddress connectionAddress;

        DialogSession(String name) {
            this.name = name;
        }
    }

    public static final class PendingDialogState {

        public static final PendingDialogState NONE =
            new PendingDialogState(null, null, null, false, false, null);

        private final String loginPassword;
        private final String recoveryEmail;
        private final PendingRegistration registration;
        private final boolean skipPostJoinDialog;
        private final boolean forceLogin;
        private final String kickMessage;
        private final Verification verification;

        public PendingDialogState(String loginPassword, String recoveryEmail, PendingRegistration registration,
                                  boolean skipPostJoinDialog, boolean forceLogin, String kickMessage) {
            this(loginPassword, recoveryEmail, registration, skipPostJoinDialog, forceLogin, kickMessage, null);
        }

        public PendingDialogState(String loginPassword, String recoveryEmail, PendingRegistration registration,
                                  boolean skipPostJoinDialog, boolean forceLogin, String kickMessage,
                                  Verification verification) {
            this.loginPassword = loginPassword;
            this.recoveryEmail = recoveryEmail;
            this.registration = registration;
            this.skipPostJoinDialog = skipPostJoinDialog;
            this.forceLogin = forceLogin;
            this.kickMessage = kickMessage;
            this.verification = verification;
        }

        public String loginPassword() { return loginPassword; }
        public String recoveryEmail() { return recoveryEmail; }
        public PendingRegistration registration() { return registration; }
        public boolean skipPostJoinDialog() { return skipPostJoinDialog; }
        public boolean forceLogin() { return forceLogin; }
        public String kickMessage() { return kickMessage; }
        public Verification verification() { return verification; }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (o == null || getClass() != o.getClass()) return false;
            PendingDialogState that = (PendingDialogState) o;
            return skipPostJoinDialog == that.skipPostJoinDialog && forceLogin == that.forceLogin
                && Objects.equals(loginPassword, that.loginPassword) && Objects.equals(recoveryEmail, that.recoveryEmail)
                && Objects.equals(registration, that.registration)
                && Objects.equals(kickMessage, that.kickMessage) && Objects.equals(verification, that.verification);
        }

        @Override
        public int hashCode() {
            return Objects.hash(loginPassword, recoveryEmail, registration, skipPostJoinDialog, forceLogin, kickMessage,
                verification);
        }

        @Override
        public String toString() {
            // never print the password
            return "PendingDialogState[recoveryEmail=" + recoveryEmail + ", registration=" + registration
                + ", skipPostJoinDialog=" + skipPostJoinDialog + ", forceLogin=" + forceLogin
                + ", kickMessage=" + kickMessage + "]";
        }
    }

    /**
     * Native-only continuation proof. It exposes method and matching operations, never the password hash,
     * second-factor secret or plaintext credential. Construction is restricted to the session service.
     */
    public static final class Verification {
        private final AuthenticationMethod method;
        private final String name;
        private final String passwordHash;
        private final String passwordSalt;
        private final String totpKey;
        private final long registrationDate;
        private final UUID premiumUuid;

        private Verification(AuthenticationMethod method, PlayerAuth account, UUID premiumUuid) {
            this.method = method;
            this.name = account == null ? null : account.getNickname().toLowerCase(Locale.ROOT);
            HashedPassword password = account == null ? null : account.getPassword();
            this.passwordHash = password == null ? null : password.getHash();
            this.passwordSalt = password == null ? null : password.getSalt();
            this.totpKey = account == null ? null : account.getTotpKey();
            this.registrationDate = account == null ? 0 : account.getRegistrationDate();
            this.premiumUuid = premiumUuid;
        }

        public AuthenticationMethod method() { return method; }
        public UUID premiumUuid() { return premiumUuid; }
        public boolean pendingEnrollment() { return method == AuthenticationMethod.PREMIUM_ENROLLMENT; }
        public boolean isPasswordVerification() {
            return method == AuthenticationMethod.PASSWORD || method == AuthenticationMethod.PASSWORD_TOTP;
        }
        public boolean isForceLoginVerification() {
            return method == AuthenticationMethod.FORCE_LOGIN;
        }
        public boolean isPremiumVerification() {
            return method == AuthenticationMethod.PREMIUM || method == AuthenticationMethod.PREMIUM_ENROLLMENT;
        }

        /** Revalidates credential/factor/account identity after admission tasks or before native finalization. */
        public boolean matchesAccount(PlayerAuth account) {
            if (method == AuthenticationMethod.REGISTRATION) {
                return account == null;
            }
            if (account == null || !name.equals(account.getNickname().toLowerCase(Locale.ROOT))
                || registrationDate != account.getRegistrationDate() || !Objects.equals(totpKey, account.getTotpKey())) {
                return false;
            }
            HashedPassword password = account.getPassword();
            if (!Objects.equals(passwordHash, password == null ? null : password.getHash())
                || !Objects.equals(passwordSalt, password == null ? null : password.getSalt())) {
                return false;
            }
            if (method == AuthenticationMethod.PREMIUM) {
                return account.isPremium() && premiumUuid.equals(account.getPremiumUuid());
            }
            // A pending enrollment may already have been persisted by this verified join continuation.
            return method != AuthenticationMethod.PREMIUM_ENROLLMENT || !account.isPremium()
                || premiumUuid.equals(account.getPremiumUuid());
        }

        @Override
        public String toString() { return "PreJoinVerification[method=" + method + "]"; }
    }

    public static final class PendingRegistration {
        private final String primaryValue;
        private final String secondaryValue;
        private final boolean isEmailRegistration;

        public PendingRegistration(String primaryValue, String secondaryValue, boolean isEmailRegistration) {
            this.primaryValue = primaryValue;
            this.secondaryValue = secondaryValue;
            this.isEmailRegistration = isEmailRegistration;
        }

        public String primaryValue() { return primaryValue; }
        public String secondaryValue() { return secondaryValue; }
        public boolean isEmailRegistration() { return isEmailRegistration; }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (o == null || getClass() != o.getClass()) return false;
            PendingRegistration that = (PendingRegistration) o;
            return isEmailRegistration == that.isEmailRegistration && Objects.equals(primaryValue, that.primaryValue)
                && Objects.equals(secondaryValue, that.secondaryValue);
        }

        @Override
        public int hashCode() {
            return Objects.hash(primaryValue, secondaryValue, isEmailRegistration);
        }

        @Override
        public String toString() {
            // never print the values: a password registration keeps the password in them
            return "PendingRegistration[isEmailRegistration=" + isEmailRegistration + "]";
        }
    }
}
