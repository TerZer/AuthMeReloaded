package fr.xephi.authme.listener;

import fr.xephi.authme.events.PreJoinVerifiedEvent;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

class PreJoinAdmissionTasksTest {
    @Test
    void laterListenerRejectionNeverStartsAnEarlierListenersTask() {
        var event = event();
        var started = new AtomicBoolean();
        event.addTask(() -> { started.set(true); return CompletableFuture.completedFuture(null); });
        event.reject("Atmesta");
        assertEquals("Atmesta", await(event, () -> true));
        assertFalse(started.get());
        assertFalse(event.isAdmissionApproved());
    }

    @Test
    void allTasksMustFinishAndNativeApprovalIsStillSeparate() {
        var event = event();
        event.addTask(() -> CompletableFuture.completedFuture(null));
        assertNull(await(event, () -> true));
        assertFalse(event.isAdmissionApproved(), "only the native final proof check may approve");
    }

    @Test
    void failedTaskCancelsOtherOutstandingTasksWithoutWaitingForTimeout() {
        var event = event();
        var outstanding = new CompletableFuture<>();
        event.addTask(() -> outstanding);
        event.addTask(() -> CompletableFuture.failedFuture(new IllegalStateException("failed")));
        assertEquals("failed", await(event, () -> true));
        assertTrue(outstanding.isCancelled());
        assertFalse(event.isAdmissionApproved());
    }

    @Test
    void timeoutNeverApprovesAndCancelsPendingWork() {
        var event = event();
        var pending = new CompletableFuture<>();
        event.addTask(() -> pending);
        assertEquals("timeout", PreJoinAdmissionTasks.await(event, Duration.ofMillis(1), () -> true, "failed", "timeout"));
        assertTrue(pending.isCancelled());
        assertFalse(event.isAdmissionApproved());
    }

    @Test
    void supersededOrDisconnectedSessionCannotStartTasks() {
        var event = event();
        var started = new AtomicBoolean();
        event.addTask(() -> { started.set(true); return CompletableFuture.completedFuture(null); });
        assertEquals("failed", await(event, () -> false));
        assertFalse(started.get());
    }

    @Test
    void nullOrThrowingTaskFactoryFailsClosed() {
        var event = event();
        event.addTask(() -> null);
        assertEquals("failed", await(event, () -> true));
        var throwing = event();
        throwing.addTask(() -> { throw new IllegalStateException("failed"); });
        assertEquals("failed", await(throwing, () -> true));
    }

    private static String await(PreJoinVerifiedEvent event, java.util.function.BooleanSupplier valid) {
        return PreJoinAdmissionTasks.await(event, Duration.ofSeconds(1), valid, "failed", "timeout");
    }

    private static PreJoinVerifiedEvent event() {
        return new PreJoinVerifiedEvent("Bobby", UUID.randomUUID(), null, 1,
            PreJoinVerifiedEvent.AuthenticationMethod.PASSWORD, new Object());
    }
}
