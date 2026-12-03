package fr.xephi.authme.listener;

import fr.xephi.authme.data.TempbanManager;
import fr.xephi.authme.data.auth.PlayerAuth;
import fr.xephi.authme.data.captcha.LoginCaptchaManager;
import fr.xephi.authme.datasource.DataSource;
import fr.xephi.authme.events.PreJoinVerifiedEvent;
import fr.xephi.authme.message.MessageKey;
import fr.xephi.authme.message.Messages;
import fr.xephi.authme.platform.PaperDialogHelper;
import fr.xephi.authme.security.PasswordSecurity;
import fr.xephi.authme.security.crypts.HashedPassword;
import fr.xephi.authme.security.totp.TotpAuthenticator;
import fr.xephi.authme.service.BukkitService;
import fr.xephi.authme.service.CommonService;
import fr.xephi.authme.service.DialogWindowService;
import fr.xephi.authme.service.PreJoinDialogService;
import io.papermc.paper.connection.PlayerConfigurationConnection;
import io.papermc.paper.dialog.DialogResponseView;
import net.kyori.adventure.audience.Audience;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class PreJoinLoginProcessorTest {
    private final PreJoinDialogService sessions = new PreJoinDialogService();
    private final long id = sessions.openSession("bobby");
    private final CompletableFuture<String> response = new CompletableFuture<>();
    private final DataSource database = mock(DataSource.class);
    private final PasswordSecurity passwords = mock(PasswordSecurity.class);
    private final BukkitService bukkit = mock(BukkitService.class);
    private final TotpAuthenticator totp = mock(TotpAuthenticator.class);
    private final Messages messages = mock(Messages.class);
    private final PlayerConfigurationConnection connection = mock(PlayerConfigurationConnection.class);
    private final PlayerAuth account = PlayerAuth.builder().name("bobby").password(new HashedPassword("hash"))
        .totpKey("secret").build();
    private PreJoinLoginProcessor processor;

    @BeforeEach
    void setUp() {
        var pending = new ConcurrentHashMap<Long, CompletableFuture<String>>();
        pending.put(id, response);
        processor = new PreJoinLoginProcessor(messages, mock(LoginCaptchaManager.class), mock(TempbanManager.class),
            database, passwords, bukkit, sessions, mock(DialogWindowService.class), mock(CommonService.class), pending,
            ConcurrentHashMap.newKeySet(), new ConcurrentHashMap<>(), totp);
        when(connection.isConnected()).thenReturn(true);
        when(connection.getAudience()).thenReturn(mock(Audience.class));
        when(database.getAuth("bobby")).thenReturn(account);
        when(passwords.comparePassword("password", account.getPassword(), "Bobby")).thenReturn(true);
        for (MessageKey key : new MessageKey[]{MessageKey.DIALOG_TWO_FACTOR_TITLE, MessageKey.DIALOG_TWO_FACTOR_CODE,
            MessageKey.DIALOG_TWO_FACTOR_BUTTON, MessageKey.DIALOG_CANCEL_BUTTON, MessageKey.DIALOG_TWO_FACTOR_BODY,
            MessageKey.TWO_FACTOR_INVALID_CODE, MessageKey.ERROR}) {
            when(messages.retrieveSingle("Bobby", key)).thenReturn(key.name());
        }
        doAnswer(call -> { call.<Runnable>getArgument(0).run(); return null; })
            .when(bukkit).runTaskAsynchronously(any(Runnable.class));
    }

    @Test
    void validPasswordCannotCompleteAuthenticationBeforeTotp() {
        try (var dialogs = mockStatic(PaperDialogHelper.class, withSettings().mockMaker(org.mockito.MockMakers.INLINE))) {
            processor.processLogin(id, connection, "Bobby", answer("password", "password"));
            assertFalse(response.isDone());
            assertNull(sessions.verification(id));
            assertNull(sessions.peekSession(id).loginPassword());
            dialogs.verify(() -> PaperDialogHelper.createPreJoinTotpDialog(any()));
        }
    }

    @Test
    void invalidCodeKeepsChallengeOpenAndValidCodeCompletesTheSameSession() {
        try (var dialogs = mockStatic(PaperDialogHelper.class, withSettings().mockMaker(org.mockito.MockMakers.INLINE))) {
            processor.processLogin(id, connection, "Bobby", answer("password", "password"));
            when(totp.checkCode(any(PlayerAuth.class), eq("123456"))).thenReturn(false, true);
            processor.processTotp(id, connection, "Bobby", answer("code", "123456"));
            assertFalse(response.isDone());
            assertNull(sessions.verification(id));
            processor.processTotp(id, connection, "Bobby", answer("code", "123456"));
            assertTrue(response.isDone());
            assertNull(response.join());
            assertEquals(PreJoinVerifiedEvent.AuthenticationMethod.PASSWORD_TOTP, sessions.verification(id).method());
            assertTrue(sessions.verification(id).matchesAccount(account));
        }
    }

    @Test
    void changedPasswordOrTotpKeyInvalidatesThePendingFactorChallenge() {
        try (var dialogs = mockStatic(PaperDialogHelper.class, withSettings().mockMaker(org.mockito.MockMakers.INLINE))) {
            processor.processLogin(id, connection, "Bobby", answer("password", "password"));
            account.setPassword(new HashedPassword("replacement"));
            processor.processTotp(id, connection, "Bobby", answer("code", "123456"));
            assertEquals(MessageKey.ERROR.name(), response.join());
            assertNull(sessions.verification(id));
            verifyNoInteractions(totp);
        }
    }

    @Test
    void duplicateSubmitsOnlyScheduleOneCheckAndSupersededSessionsCannotVerify() {
        List<Runnable> queued = new ArrayList<>();
        doAnswer(call -> { queued.add(call.getArgument(0)); return null; })
            .when(bukkit).runTaskAsynchronously(any(Runnable.class));
        processor.processLogin(id, connection, "Bobby", answer("password", "password"));
        processor.processLogin(id, connection, "Bobby", answer("password", "password"));
        assertEquals(1, queued.size());
        sessions.openSession("bobby");
        queued.get(0).run();
        verifyNoInteractions(passwords);
        assertNull(sessions.verification(id));
    }

    @Test
    void accountMutationDuringPasswordHashingCannotChangeWhatTheProofVerified() {
        account.setTotpKey(null);
        when(passwords.comparePassword("password", account.getPassword(), "Bobby")).thenAnswer(call -> {
            account.setPassword(new HashedPassword("replacement"));
            return true;
        });
        processor.processLogin(id, connection, "Bobby", answer("password", "password"));
        assertTrue(response.isDone());
        assertNotNull(sessions.verification(id));
        assertFalse(sessions.verification(id).matchesAccount(account),
            "final native account validation must reject the password changed during hashing");
    }

    private static DialogResponseView answer(String key, String value) {
        var view = mock(DialogResponseView.class);
        when(view.getText(key)).thenReturn(value);
        return view;
    }
}
