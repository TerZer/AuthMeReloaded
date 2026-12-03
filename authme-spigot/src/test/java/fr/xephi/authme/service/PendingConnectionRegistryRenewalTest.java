package fr.xephi.authme.service;

import io.papermc.paper.connection.PlayerConnection;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class PendingConnectionRegistryRenewalTest {
    @Test
    void admissionCanRenewAcrossTheSameSocketPhaseSwitch() {
        var registry = new PendingConnectionRegistry();
        var login = connection(50000);
        var configuration = connection(50000);
        assertTrue(registry.tryClaim("Bobby", login, 1000));
        assertTrue(registry.renewClaim("bobby", configuration, 300000));
        assertTrue(registry.holdsClaim("Bobby", configuration));
        assertFalse(registry.tryClaim("Bobby", connection(50001), 1000));
    }

    @Test
    void renewalCannotCreateOrStealAnotherConnectionsClaim() {
        var registry = new PendingConnectionRegistry();
        var owner = connection(50000);
        var other = connection(50001);
        assertFalse(registry.renewClaim("Bobby", owner, 300000));
        assertTrue(registry.tryClaim("Bobby", owner, 1000));
        assertFalse(registry.renewClaim("Bobby", other, 300000));
        assertTrue(registry.holdsClaim("Bobby", owner));
    }

    @Test
    void disconnectedSocketCannotExtendItsReservation() {
        var registry = new PendingConnectionRegistry();
        var owner = connection(50000);
        registry.tryClaim("Bobby", owner, 1000);
        when(owner.isConnected()).thenReturn(false);
        assertFalse(registry.renewClaim("Bobby", owner, 300000));
    }

    private static PlayerConnection connection(int port) {
        var connection = mock(PlayerConnection.class);
        when(connection.getAddress()).thenReturn(new InetSocketAddress("127.0.0.1", port));
        when(connection.isConnected()).thenReturn(true);
        return connection;
    }
}
