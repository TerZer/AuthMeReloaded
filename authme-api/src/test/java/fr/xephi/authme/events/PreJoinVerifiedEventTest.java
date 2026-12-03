package fr.xephi.authme.events;

import org.junit.jupiter.api.Test;

import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class PreJoinVerifiedEventTest {
    @Test
    void factoriesRemainLazyUntilThePlatformStartsThemAfterDispatch() {
        Object connection = new Object();
        PreJoinVerifiedEvent event = event(connection);
        AtomicInteger started = new AtomicInteger();
        event.addTask(() -> {
            started.incrementAndGet();
            return CompletableFuture.completedFuture(null);
        });
        event.reject("Serverio išteklių paketas nepasiekiamas.");
        event.seal();
        assertEquals(0, started.get());
        assertNotNull(event.getRejectionReason());
        assertFalse(event.isAdmissionApproved());
        assertThrows(IllegalStateException.class, event::approveAdmission);
        assertSame(connection, event.getConnection(Object.class));
        assertThrows(UnsupportedOperationException.class, () -> event.getTaskFactories().clear());
        assertThrows(IllegalStateException.class, () -> event.addTask(() -> CompletableFuture.completedFuture(null)));
        assertThrows(IllegalStateException.class, () -> event.reject("Too late"));
    }

    @Test
    void nativeApprovalIsSeparateFromCredentialVerificationAndRequiresCompletedDispatch() {
        PreJoinVerifiedEvent event = event(new Object());
        assertFalse(event.isAdmissionApproved());
        assertThrows(IllegalStateException.class, event::approveAdmission);
        event.seal();
        event.approveAdmission();
        assertTrue(event.isAdmissionApproved());
    }

    @Test
    void identityAndMetadataBelongToAnAsynchronousConnectionNotAPlayer() {
        PreJoinVerifiedEvent event = event(new Object());
        assertTrue(event.isAsynchronous());
        assertEquals("Player", event.getPlayerName());
        assertEquals(7, event.getSessionId());
        assertEquals(PreJoinVerifiedEvent.AuthenticationMethod.PASSWORD_TOTP, event.getAuthenticationMethod());
        assertThrows(ClassCastException.class, () -> event.getConnection(String.class));
        assertSame(PreJoinVerifiedEvent.getHandlerList(), event.getHandlers());
    }

    @Test
    void firstRejectionCannotBeOverriddenByAnotherListener() {
        PreJoinVerifiedEvent event = event(new Object());
        event.reject("First denial");
        event.reject("Second denial");
        assertEquals("First denial", event.getRejectionReason());
        assertThrows(IllegalArgumentException.class, () -> event.reject(" "));
        assertThrows(NullPointerException.class, () -> event.addTask(null));
    }

    private static PreJoinVerifiedEvent event(Object connection) {
        return new PreJoinVerifiedEvent("Player", UUID.randomUUID(), null, 7,
            PreJoinVerifiedEvent.AuthenticationMethod.PASSWORD_TOTP, connection);
    }
}
