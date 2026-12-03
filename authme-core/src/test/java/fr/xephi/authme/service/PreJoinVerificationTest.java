package fr.xephi.authme.service;

import fr.xephi.authme.data.auth.PlayerAuth;
import fr.xephi.authme.events.PreJoinVerifiedEvent.AuthenticationMethod;
import fr.xephi.authme.security.crypts.HashedPassword;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.*;

class PreJoinVerificationTest {
    private static final InetSocketAddress FIRST = new InetSocketAddress("127.0.0.1", 12345);
    private static final InetSocketAddress SECOND = new InetSocketAddress("127.0.0.1", 12346);

    @Test
    void passwordProofDropsPlaintextAndOnlyItsBoundConnectionCanConsumeItOnce() {
        PreJoinDialogService service = new PreJoinDialogService();
        long session = service.openSession("alice");
        assertTrue(service.bindSessionConnection(session, FIRST));
        service.storePendingLoginPassword(session, "plaintext-secret");
        assertTrue(service.verifyPassword(session, account(), false));
        assertNull(service.peekSession(session).loginPassword());
        assertEquals(AuthenticationMethod.PASSWORD, service.verification(session).method());
        assertSame(PreJoinDialogService.PendingDialogState.NONE, service.consumeSession("alice", SECOND));
        assertTrue(service.isSessionCurrent(session));
        assertNotNull(service.consumeSession("alice", FIRST).verification());
        assertSame(PreJoinDialogService.PendingDialogState.NONE, service.consumeSession("alice", FIRST));
    }

    @Test
    void requiredSecondFactorMustCompleteAndCredentialChangesInvalidateProof() {
        PreJoinDialogService service = new PreJoinDialogService();
        long session = service.openSession("alice");
        PlayerAuth account = account();
        account.setTotpKey("factor-secret");
        assertFalse(service.verifyPassword(session, account, false));
        assertNull(service.verification(session));
        assertTrue(service.verifyPassword(session, account, true));
        PreJoinDialogService.Verification proof = service.verification(session);
        assertEquals(AuthenticationMethod.PASSWORD_TOTP, proof.method());
        assertTrue(proof.matchesAccount(account));
        account.setTotpKey("rotated-secret");
        assertFalse(proof.matchesAccount(account));
        account.setTotpKey("factor-secret");
        account.setPassword(new HashedPassword("replacement-hash", "salt"));
        assertFalse(proof.matchesAccount(account));
        account.setPassword(new HashedPassword("hash-secret", "salt-secret"));
        PlayerAuth replacement = PlayerAuth.builder().name("alice")
            .password(new HashedPassword("hash-secret", "salt-secret")).totpKey("factor-secret")
            .registrationDate(123457L).build();
        assertFalse(proof.matchesAccount(replacement));
        assertFalse(proof.toString().contains("secret"));
    }

    @Test
    void laterSameNameSessionCannotInheritOrBeErasedByAnEarlierConnection() {
        PreJoinDialogService service = new PreJoinDialogService();
        long old = service.openSession("alice");
        service.bindSessionConnection(old, FIRST);
        CompletableFuture<String> waiting = new CompletableFuture<>();
        service.registerPreJoinFuture(old, waiting);
        service.verifyPassword(old, account(), false);
        long current = service.openSession("alice");
        service.bindSessionConnection(current, SECOND);
        service.verifyPassword(current, account(), false);
        assertTrue(waiting.isDone());
        assertFalse(service.isSessionCurrent(old));
        assertFalse(service.verifyPassword(old, account(), false));
        assertNull(service.verification(old));
        assertSame(PreJoinDialogService.PendingDialogState.NONE, service.consumeSession("alice", FIRST));
        assertTrue(service.isSessionCurrent(current));
        assertNotNull(service.consumeSession("alice", SECOND).verification());
    }

    @Test
    void premiumProofSurvivesCacheExpiryButCannotAuthenticateAChangedAccountOrOptOut() {
        PreJoinDialogService service = new PreJoinDialogService();
        long session = service.openSession("alice");
        PlayerAuth account = account();
        UUID premium = UUID.randomUUID();
        account.setPremiumUuid(premium);
        assertFalse(service.verifyPremium(session, account, UUID.randomUUID(), false));
        assertTrue(service.verifyPremium(session, account, premium, false));
        PreJoinDialogService.Verification proof = service.verification(session);
        // The proof holds no dependency on PremiumLoginVerifier or its 60-second expiry.
        assertEquals(premium, proof.premiumUuid());
        assertTrue(proof.matchesAccount(account));
        account.setPremiumUuid(null);
        assertFalse(proof.matchesAccount(account));
        assertFalse(proof.matchesAccount(null));
    }

    @Test
    void pendingPremiumProofAllowsOnlyItsRetainedCandidateAndOriginalCredentialIdentity() {
        PreJoinDialogService service = new PreJoinDialogService();
        long session = service.openSession("alice");
        PlayerAuth account = account();
        UUID premium = UUID.randomUUID();
        assertTrue(service.verifyPremium(session, account, premium, true));
        PreJoinDialogService.Verification proof = service.verification(session);
        assertTrue(proof.pendingEnrollment());
        assertTrue(proof.matchesAccount(account));
        account.setPremiumUuid(premium);
        assertTrue(proof.matchesAccount(account));
        account.setPremiumUuid(UUID.randomUUID());
        assertFalse(proof.matchesAccount(account));
        account.setPremiumUuid(null);
        account.setPassword(new HashedPassword("another-password-hash"));
        assertFalse(proof.matchesAccount(account));
    }

    @Test
    void registrationVerificationRequiresNativeStagedInputAndNoExistingAccount() {
        PreJoinDialogService service = new PreJoinDialogService();
        long session = service.openSession("alice");
        assertFalse(service.verifyRegistration(session));
        service.storePendingPasswordRegistration(session, "registration-secret", null);
        assertTrue(service.verifyRegistration(session));
        assertEquals(AuthenticationMethod.REGISTRATION, service.verification(session).method());
        assertTrue(service.verification(session).matchesAccount(null));
        assertFalse(service.verification(session).matchesAccount(account()));
        assertFalse(service.verification(session).toString().contains("registration-secret"));
    }

    @Test
    void verifiedSessionCannotBeConsumedWithoutItsConnectionBindingOrReboundToAnotherSocket() {
        PreJoinDialogService service = new PreJoinDialogService();
        long session = service.openSession("alice");
        service.verifyPassword(session, account(), false);
        assertSame(PreJoinDialogService.PendingDialogState.NONE, service.consumeSession("alice", FIRST));
        assertTrue(service.bindSessionConnection(session, FIRST));
        assertFalse(service.bindSessionConnection(session, SECOND));
        assertNotNull(service.consumeSession("alice", FIRST).verification());
    }

    private static PlayerAuth account() {
        return PlayerAuth.builder().name("alice").password(new HashedPassword("hash-secret", "salt-secret"))
            .registrationDate(123456L).build();
    }

    @Test
    void forceLoginProofRequiresApprovedCurrentSessionAndExistingMatchingAccount() {
        PreJoinDialogService service = new PreJoinDialogService();
        long session = service.openSession("alice");
        service.bindSessionConnection(session, FIRST);
        PlayerAuth account = account();
        account.setTotpKey("factor-secret");
        assertFalse(service.verifyForceLogin(session, account));
        CompletableFuture<String> waiting = new CompletableFuture<>();
        service.registerPreJoinFuture(session, waiting);
        assertTrue(service.approvePreJoinForceLogin("alice"));
        assertFalse(service.verifyForceLogin(session, null));
        assertFalse(service.verifyForceLogin(session, PlayerAuth.builder().name("other").build()));
        assertTrue(service.verifyForceLogin(session, account));
        PreJoinDialogService.Verification proof = service.verification(session);
        assertEquals(AuthenticationMethod.FORCE_LOGIN, proof.method());
        assertTrue(proof.isForceLoginVerification());
        assertFalse(proof.isPasswordVerification());
        assertTrue(proof.matchesAccount(account));
        assertSame(PreJoinDialogService.PendingDialogState.NONE, service.consumeSession("alice", SECOND));
        assertSame(proof, service.consumeSession("alice", FIRST).verification());
        assertSame(PreJoinDialogService.PendingDialogState.NONE, service.consumeSession("alice", FIRST));
        account.setPassword(new HashedPassword("replacement"));
        assertFalse(proof.matchesAccount(account));
    }

    @Test
    void completedOrSupersededDialogCannotCreateOrTransferForceLoginApproval() {
        PreJoinDialogService service = new PreJoinDialogService();
        long old = service.openSession("alice");
        service.bindSessionConnection(old, FIRST);
        CompletableFuture<String> completed = CompletableFuture.completedFuture("timeout");
        service.registerPreJoinFuture(old, completed);
        assertFalse(service.approvePreJoinForceLogin("alice"));
        assertFalse(service.peekSession(old).forceLogin());
        CompletableFuture<String> waiting = new CompletableFuture<>();
        service.registerPreJoinFuture(old, waiting);
        assertTrue(service.approvePreJoinForceLogin("alice"));
        long current = service.openSession("alice");
        service.bindSessionConnection(current, SECOND);
        assertFalse(service.verifyForceLogin(old, account()));
        assertFalse(service.verifyForceLogin(current, account()));
        assertNull(service.verification(current));
    }
}
