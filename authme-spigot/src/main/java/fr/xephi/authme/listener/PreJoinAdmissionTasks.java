package fr.xephi.authme.listener;

import fr.xephi.authme.events.PreJoinVerifiedEvent;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

/** Bounded asynchronous configuration admission, after every event listener had a chance to reject. */
final class PreJoinAdmissionTasks {
    private PreJoinAdmissionTasks() { }

    static String await(PreJoinVerifiedEvent event, Duration timeout, BooleanSupplier current,
                        String failed, String timedOut) {
        event.seal();
        if (event.getRejectionReason() != null) return event.getRejectionReason();
        List<CompletableFuture<?>> pending = new ArrayList<>();
        boolean success = false;
        long deadline = System.nanoTime() + timeout.toNanos();
        try {
            if (!current.getAsBoolean()) return failed;
            for (Supplier<? extends CompletionStage<?>> factory : event.getTaskFactories()) {
                if (!current.getAsBoolean()) return failed;
                CompletionStage<?> stage = factory.get();
                if (stage == null) return failed;
                pending.add(stage.toCompletableFuture());
            }
            CompletableFuture<?> all = CompletableFuture.allOf(pending.toArray(new CompletableFuture<?>[0]));
            while (true) {
                if (!current.getAsBoolean()) return failed;
                for (CompletableFuture<?> task : pending) {
                    if (task.isCompletedExceptionally()) task.join();
                }
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) return timedOut;
                try {
                    all.get(Math.min(remaining, TimeUnit.MILLISECONDS.toNanos(100)), TimeUnit.NANOSECONDS);
                    success = current.getAsBoolean();
                    return success ? null : failed;
                } catch (TimeoutException waiting) {
                    // Bound every wait and notice disconnect/session replacement even if a task never completes.
                }
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return failed;
        } catch (ExecutionException | RuntimeException | LinkageError error) {
            return failed;
        } finally {
            if (!success) pending.forEach(task -> task.cancel(true));
        }
    }
}
