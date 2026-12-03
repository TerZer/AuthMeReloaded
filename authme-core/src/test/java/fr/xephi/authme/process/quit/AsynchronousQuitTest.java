package fr.xephi.authme.process.quit;

import fr.xephi.authme.AuthMe;
import fr.xephi.authme.TestHelper;
import fr.xephi.authme.data.ProxySessionManager;
import fr.xephi.authme.data.VerificationCodeManager;
import fr.xephi.authme.data.auth.PlayerAuth;
import fr.xephi.authme.data.auth.PlayerCache;
import fr.xephi.authme.datasource.DataSource;
import fr.xephi.authme.service.CommonService;
import fr.xephi.authme.service.DialogStateService;
import fr.xephi.authme.service.PremiumLoginVerifier;
import fr.xephi.authme.service.TeleportationService;
import fr.xephi.authme.service.ValidationService;
import fr.xephi.authme.settings.SpawnLoader;
import fr.xephi.authme.settings.properties.PluginSettings;
import fr.xephi.authme.settings.properties.RestrictionSettings;
import org.bukkit.entity.Player;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * Test for {@link AsynchronousQuit}.
 */
@ExtendWith(MockitoExtension.class)
class AsynchronousQuitTest {

    @InjectMocks
    private AsynchronousQuit asynchronousQuit;

    @Mock
    private AuthMe plugin;
    @Mock
    private DataSource database;
    @Mock
    private CommonService service;
    @Mock
    private PlayerCache playerCache;
    @Mock
    private SpawnLoader spawnLoader;
    @Mock
    private ValidationService validationService;
    @Mock
    private VerificationCodeManager codeManager;
    @Mock
    private TeleportationService teleportationService;
    @Mock
    private DialogStateService dialogStateService;
    @Mock
    private ProxySessionManager proxySessionManager;
    @Mock
    private PremiumLoginVerifier premiumLoginVerifier;

    @BeforeAll
    static void initLogger() {
        TestHelper.setupLogger();
    }

    @Test
    void shouldDropAutoLoginGrantsOnQuit() {
        Player player = mock(Player.class);
        given(player.getName()).willReturn("Bobby");

        asynchronousQuit.processQuit(player);

        verify(proxySessionManager).removeLoginRequest("bobby");
        verify(premiumLoginVerifier).removeVerified("bobby", player.getAddress());
        verify(playerCache).removePlayer("bobby");
    }

    @Test
    void shouldUnauthenticatePlayerEvenIfSessionUpdateFails() {
        Player player = mockLoggedInPlayer();
        given(service.getProperty(RestrictionSettings.SAVE_QUIT_LOCATION)).willReturn(false);
        doThrow(IllegalStateException.class).when(database).updateSession(any(PlayerAuth.class));

        assertThrows(IllegalStateException.class, () -> asynchronousQuit.processQuit(player));

        verify(playerCache).removePlayer("bobby");
        verify(database).setUnlogged("bobby");
    }

    @Test
    void shouldContinueQuitIfQuitLocationCannotBeSaved() {
        Player player = mockLoggedInPlayer();
        given(service.getProperty(RestrictionSettings.SAVE_QUIT_LOCATION)).willReturn(true);
        given(spawnLoader.getPlayerLocationOrSpawn(player)).willThrow(IllegalStateException.class);

        asynchronousQuit.processQuit(player);

        verify(database, never()).updateQuitLoc(any(PlayerAuth.class));
        verify(database).updateSession(any(PlayerAuth.class));
        verify(playerCache).removePlayer("bobby");
    }

    @Test
    void shouldKeepSessionUpdateWhenAddressIsAlreadyGone() {
        Player player = mock(Player.class);
        given(player.getName()).willReturn("Bobby");
        given(player.getAddress()).willReturn(null);
        given(playerCache.isAuthenticated("bobby")).willReturn(true);
        given(playerCache.getAuth("bobby")).willReturn(
            PlayerAuth.builder().name("bobby").lastIp("203.0.113.5").build());
        given(service.getProperty(PluginSettings.SESSIONS_ENABLED)).willReturn(true);
        given(service.getProperty(RestrictionSettings.SAVE_QUIT_LOCATION)).willReturn(false);

        asynchronousQuit.processQuit(player);

        verify(database).updateSession(org.mockito.ArgumentMatchers.argThat(
            auth -> "203.0.113.5".equals(auth.getLastIp())));
        verify(playerCache).removePlayer("bobby");
    }

    private Player mockLoggedInPlayer() {
        Player player = mock(Player.class);
        given(player.getName()).willReturn("Bobby");
        TestHelper.mockIpAddressToPlayer(player, "203.0.113.5");
        given(playerCache.isAuthenticated("bobby")).willReturn(true);
        given(service.getProperty(PluginSettings.SESSIONS_ENABLED)).willReturn(true);
        return player;
    }
}
