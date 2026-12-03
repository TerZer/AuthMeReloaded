package fr.xephi.authme.listener;

import com.destroystokyo.paper.profile.PlayerProfile;
import fr.xephi.authme.data.auth.PlayerAuth;
import fr.xephi.authme.datasource.DataSource;
import fr.xephi.authme.events.PreJoinVerifiedEvent;
import fr.xephi.authme.message.MessageKey;
import fr.xephi.authme.message.Messages;
import fr.xephi.authme.security.crypts.HashedPassword;
import fr.xephi.authme.service.BukkitService;
import fr.xephi.authme.service.CommonService;
import fr.xephi.authme.service.PendingConnectionRegistry;
import fr.xephi.authme.service.PreJoinDialogService;
import fr.xephi.authme.service.ValidationService;
import fr.xephi.authme.settings.properties.RegistrationSettings;
import io.papermc.paper.connection.PlayerConfigurationConnection;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static fr.xephi.authme.listener.PaperDialogFlowTestSupport.connectionSessions;
import static fr.xephi.authme.listener.PaperDialogFlowTestSupport.setField;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class PaperVerifiedAdmissionTest {
    private final PaperDialogFlowListener listener = new PaperDialogFlowListener();
    private final PreJoinDialogService sessions = new PreJoinDialogService();
    private final long id = sessions.openSession("bobby");
    private final PlayerAuth account = PlayerAuth.builder().name("bobby").password(new HashedPassword("hash")).build();
    private final DataSource database = mock(DataSource.class);
    private final BukkitService bukkit = mock(BukkitService.class);
    private final PlayerConfigurationConnection connection = mock(PlayerConfigurationConnection.class);
    private final AtomicReference<PreJoinVerifiedEvent> dispatched = new AtomicReference<>();

    @BeforeEach
    void setUp() throws Exception {
        var address = new InetSocketAddress("127.0.0.1", 50000);
        var profile = mock(PlayerProfile.class);
        when(profile.getName()).thenReturn("Bobby");
        when(profile.getId()).thenReturn(UUID.randomUUID());
        when(connection.getProfile()).thenReturn(profile);
        when(connection.isConnected()).thenReturn(true);
        when(connection.getAddress()).thenReturn(address);
        when(connection.getClientAddress()).thenReturn(address);
        sessions.bindSessionConnection(id, address);
        assertTrue(sessions.verifyPassword(id, account, false));
        connectionSessions(listener).put(connection, id);
        var claims = new PendingConnectionRegistry();
        claims.tryClaim("Bobby", connection, 1000);
        var common = mock(CommonService.class);
        when(common.getProperty(RegistrationSettings.PRE_JOIN_ADMISSION_TIMEOUT)).thenReturn(1);
        var messages = mock(Messages.class);
        when(messages.retrieveSingle("Bobby", MessageKey.ERROR)).thenReturn("failed");
        when(messages.retrieveSingle("Bobby", MessageKey.LOGIN_TIMEOUT_ERROR)).thenReturn("timeout");
        var validation = mock(ValidationService.class);
        when(validation.fulfillsNameRestrictions(eq("Bobby"), any())).thenReturn(true);
        when(database.getAuth("bobby")).thenReturn(account);
        setField(listener, "preJoinDialogService", sessions);
        setField(listener, "pendingConnectionRegistry", claims);
        setField(listener, "commonService", common);
        setField(listener, "messages", messages);
        setField(listener, "dataSource", database);
        setField(listener, "validationService", validation);
        setField(listener, "bukkitService", bukkit);
        doAnswer(call -> { dispatched.set(call.getArgument(0)); return null; }).when(bukkit).callEvent(any());
    }

    @Test
    void nativeApprovalOnlyFollowsTaskCompletionAndFinalProofCheck() throws Exception {
        doAnswer(call -> {
            PreJoinVerifiedEvent event = call.getArgument(0);
            dispatched.set(event);
            event.addTask(() -> CompletableFuture.completedFuture(null));
            assertFalse(event.isAdmissionApproved());
            return null;
        }).when(bukkit).callEvent(any());
        runAdmission();
        assertTrue(dispatched.get().isAdmissionApproved());
        assertSame(connection, dispatched.get().getConnection(PlayerConfigurationConnection.class));
        verify(connection, never()).disconnect(any());
    }

    @Test
    void listenerRejectionNeverStartsRegisteredResourcePackWork() throws Exception {
        var started = new AtomicBoolean();
        doAnswer(call -> {
            PreJoinVerifiedEvent event = call.getArgument(0);
            dispatched.set(event);
            event.addTask(() -> { started.set(true); return CompletableFuture.completedFuture(null); });
            event.reject("rejected");
            return null;
        }).when(bukkit).callEvent(any());
        runAdmission();
        assertFalse(started.get());
        assertFalse(dispatched.get().isAdmissionApproved());
        verify(connection).disconnect(any());
    }

    @Test
    void changedCredentialsDuringAdmissionDoNotApproveTheEarlierVerification() throws Exception {
        var changed = PlayerAuth.builder().name("bobby").password(new HashedPassword("replacement")).build();
        when(database.getAuth("bobby")).thenReturn(account, changed);
        runAdmission();
        assertFalse(dispatched.get().isAdmissionApproved());
        verify(connection).disconnect(any());
    }

    @Test
    void supersededSessionDuringTaskCannotApproveEvenIfTaskCompletesNormally() throws Exception {
        doAnswer(call -> {
            PreJoinVerifiedEvent event = call.getArgument(0);
            dispatched.set(event);
            event.addTask(() -> {
                sessions.openSession("bobby");
                return CompletableFuture.completedFuture(null);
            });
            return null;
        }).when(bukkit).callEvent(any());
        runAdmission();
        assertFalse(dispatched.get().isAdmissionApproved());
        verify(connection).disconnect(any());
    }

    private void runAdmission() throws Exception {
        var method = PaperDialogFlowListener.class.getDeclaredMethod("verifyAndAwaitAdmission",
            PlayerConfigurationConnection.class, long.class, String.class);
        method.setAccessible(true);
        method.invoke(listener, connection, id, "Bobby");
    }

    @Test
    void authorizedForceLoginStillWaitsForExtensionAdmissionBeforeApproving() throws Exception {
        account.setTotpKey("factor-not-supplied-by-player");
        var dialog = new CompletableFuture<String>();
        sessions.registerPreJoinFuture(id, dialog);
        assertTrue(sessions.approvePreJoinForceLogin("bobby"));
        var packLoaded = new CompletableFuture<Void>();
        var taskStarted = new CountDownLatch(1);
        doAnswer(call -> {
            PreJoinVerifiedEvent event = call.getArgument(0);
            dispatched.set(event);
            assertEquals(PreJoinVerifiedEvent.AuthenticationMethod.FORCE_LOGIN, event.getAuthenticationMethod());
            event.addTask(() -> { taskStarted.countDown(); return packLoaded; });
            return null;
        }).when(bukkit).callEvent(any());
        var admission = CompletableFuture.runAsync(() -> {
            try { runAdmission(); }
            catch (Exception error) { throw new RuntimeException(error); }
        });
        try {
            assertTrue(taskStarted.await(2, TimeUnit.SECONDS));
            assertFalse(admission.isDone());
            assertFalse(dispatched.get().isAdmissionApproved());
        } finally {
            packLoaded.complete(null);
        }
        admission.get(2, TimeUnit.SECONDS);
        assertTrue(dispatched.get().isAdmissionApproved());
        assertSame(connection, dispatched.get().getConnection(PlayerConfigurationConnection.class));
        verify(connection, never()).disconnect(any());
    }

    @Test
    void forcedLoginDoesNotApproveWhenAccountChangesDuringPackTask() throws Exception {
        var dialog = new CompletableFuture<String>();
        sessions.registerPreJoinFuture(id, dialog);
        assertTrue(sessions.approvePreJoinForceLogin("bobby"));
        doAnswer(call -> {
            PreJoinVerifiedEvent event = call.getArgument(0);
            dispatched.set(event);
            event.addTask(() -> {
                account.setPassword(new HashedPassword("replacement-after-force-approval"));
                return CompletableFuture.completedFuture(null);
            });
            return null;
        }).when(bukkit).callEvent(any());
        runAdmission();
        assertFalse(dispatched.get().isAdmissionApproved());
        verify(connection).disconnect(any());
    }

    @Test
    void forcedLoginDoesNotApproveSupersededSession() throws Exception {
        var dialog = new CompletableFuture<String>();
        sessions.registerPreJoinFuture(id, dialog);
        assertTrue(sessions.approvePreJoinForceLogin("bobby"));
        doAnswer(call -> {
            PreJoinVerifiedEvent event = call.getArgument(0);
            dispatched.set(event);
            event.addTask(() -> {
                sessions.openSession("bobby");
                return CompletableFuture.completedFuture(null);
            });
            return null;
        }).when(bukkit).callEvent(any());
        runAdmission();
        assertFalse(dispatched.get().isAdmissionApproved());
        verify(connection).disconnect(any());
    }

    @Test
    void failedResourcePackTaskCannotApproveAuthorizedForceLogin() throws Exception {
        sessions.registerPreJoinFuture(id, new CompletableFuture<>());
        assertTrue(sessions.approvePreJoinForceLogin("bobby"));
        doAnswer(call -> {
            PreJoinVerifiedEvent event = call.getArgument(0);
            dispatched.set(event);
            event.addTask(() -> CompletableFuture.failedFuture(new IllegalStateException("pack declined")));
            return null;
        }).when(bukkit).callEvent(any());
        runAdmission();
        assertFalse(dispatched.get().isAdmissionApproved());
        verify(connection).disconnect(any());
    }
}
