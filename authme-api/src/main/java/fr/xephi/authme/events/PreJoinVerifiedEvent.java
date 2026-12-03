package fr.xephi.authme.events;

import org.bukkit.event.HandlerList;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.CompletionStage;
import java.util.function.Supplier;

/**
 * Fired asynchronously after AuthMe verifies native pre-join credentials and required factors, or
 * accepts an authorized force-login, for one configuration connection. No Bukkit Player exists yet.
 * Registered tasks finish before AuthMe
 * releases that connection; a rejected event, failed task, timeout or stale session disconnects it.
 *
 * <p>This records native authentication, not every later Player-based integration policy. Legacy login/register
 * events and registration persistence still run after joining and retain their normal vetoes.
 * No password, hash, second-factor secret or reusable premium proof is exposed by this event.
 */
public final class PreJoinVerifiedEvent extends CustomEvent {

    /** The native authentication decision completed for this connection. */
    public enum AuthenticationMethod {
        PASSWORD, PASSWORD_TOTP, REGISTRATION, PREMIUM, PREMIUM_ENROLLMENT,
        /** An authorized server-side force-login; credentials were deliberately bypassed. */
        FORCE_LOGIN
    }

    private static final HandlerList handlers = new HandlerList();
    private final String playerName;
    private final UUID playerId;
    private final InetAddress address;
    private final long sessionId;
    private final AuthenticationMethod authenticationMethod;
    private final Object connection;
    private final List<Supplier<? extends CompletionStage<?>>> taskFactories = new ArrayList<>();
    private boolean sealed;
    private boolean admissionApproved;
    private String rejectionReason;

    /**
     * Constructor used by AuthMe's platform adapter. A session id belongs to this AuthMe runtime
     * and must always be interpreted together with the actual connection identity.
     */
    public PreJoinVerifiedEvent(String playerName, UUID playerId, InetAddress address, long sessionId,
                                AuthenticationMethod authenticationMethod, Object connection) {
        super(true);
        this.playerName = Objects.requireNonNull(playerName, "playerName");
        this.playerId = playerId;
        this.address = address;
        if (sessionId <= 0) {
            throw new IllegalArgumentException("sessionId must be positive");
        }
        this.sessionId = sessionId;
        this.authenticationMethod = Objects.requireNonNull(authenticationMethod, "authenticationMethod");
        this.connection = Objects.requireNonNull(connection, "connection");
    }

    public String getPlayerName() { return playerName; }
    public UUID getPlayerId() { return playerId; }
    public InetAddress getAddress() { return address; }
    public long getSessionId() { return sessionId; }
    public AuthenticationMethod getAuthenticationMethod() { return authenticationMethod; }

    /**
     * Returns the actual platform connection using its supported public type. On Paper/Folia this
     * is PlayerConfigurationConnection. Class.cast checks the type; it performs no reflective access.
     * The Object-backed signature keeps the shared API usable on Java 8 without a Paper dependency.
     */
    public <T> T getConnection(Class<T> connectionType) {
        return Objects.requireNonNull(connectionType, "connectionType").cast(connection);
    }

    /**
     * Registers asynchronous admission work. Do not start it in the listener: AuthMe invokes factories
     * only after every listener returns, the event is sealed, and no listener has rejected it.
     * Each returned stage must complete normally to admit the connection. Register during dispatch only.
     * Factories must return promptly without blocking: the timeout bounds the returned stage and cannot
     * interrupt a synchronous factory before it returns.
     */
    public synchronized void addTask(Supplier<? extends CompletionStage<?>> taskFactory) {
        requireOpen();
        taskFactories.add(Objects.requireNonNull(taskFactory, "taskFactory"));
    }

    /** Rejects admission with a plain-text disconnect reason. The first rejection wins. */
    public synchronized void reject(String reason) {
        requireOpen();
        Objects.requireNonNull(reason, "reason");
        if (reason.trim().isEmpty()) {
            throw new IllegalArgumentException("reason must not be blank");
        }
        if (rejectionReason == null) {
            rejectionReason = reason;
        }
    }

    /** Freezes registration after dispatch. Reserved for AuthMe's platform adapter; idempotent. */
    public synchronized void seal() {
        sealed = true;
    }

    /** Returns an immutable snapshot. Reading does not execute or freeze the factories. */
    public synchronized List<Supplier<? extends CompletionStage<?>>> getTaskFactories() {
        return Collections.unmodifiableList(new ArrayList<>(taskFactories));
    }

    public synchronized String getRejectionReason() { return rejectionReason; }

    /**
     * Whether AuthMe completed all tasks and its final native session/account check. This is false
     * while listeners run or tasks wait; credential verification at dispatch alone is not final admission.
     */
    public synchronized boolean isAdmissionApproved() { return admissionApproved; }

    /** Reserved for AuthMe after successful task completion and final native proof validation. */
    public synchronized void approveAdmission() {
        if (!sealed || rejectionReason != null) {
            throw new IllegalStateException("Cannot approve unsealed or rejected admission");
        }
        admissionApproved = true;
    }

    private void requireOpen() {
        if (sealed) {
            throw new IllegalStateException("Pre-join verification event dispatch has ended");
        }
    }

    public static HandlerList getHandlerList() { return handlers; }

    @Override
    public HandlerList getHandlers() { return handlers; }
}
