package fr.xephi.authme.listener.packetevents;

import com.github.retrooper.packetevents.protocol.player.User;
import com.github.retrooper.packetevents.protocol.player.ClientVersion;
import com.github.retrooper.packetevents.PacketEvents;
import com.github.retrooper.packetevents.PacketEventsAPI;
import com.github.retrooper.packetevents.manager.server.ServerVersion;
import fr.xephi.authme.datasource.DataSource;
import fr.xephi.authme.service.BukkitService;
import fr.xephi.authme.service.PendingPremiumCache;
import fr.xephi.authme.service.PremiumLoginVerifier;
import io.netty.channel.Channel;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.UUID;
import java.net.InetSocketAddress;

import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class PremiumVerificationPacketListenerTest {
    private final PremiumLoginVerifier verifier = mock(PremiumLoginVerifier.class);
    private final PremiumVerificationPacketListener listener = new PremiumVerificationPacketListener(
        mock(DataSource.class), verifier, mock(PendingPremiumCache.class), mock(BukkitService.class));

    @Test
    void failedHandshakeClosesWithoutBorrowingAnotherSameNameConnectionsProof() {
        User attacker = mock(User.class);
        // A legitimate connection may finish while another same-name handshake is in flight.
        listener.finishVerification(attacker, "Player", null, UUID.randomUUID(), Optional.empty());
        verify(attacker).closeConnection();
        verify(attacker, never()).receivePacketSilently(any());
        verify(verifier, never()).getVerifiedUuid(anyString(), any());
        verify(verifier, never()).storeVerified(anyString(), any(), any());
    }

    @Test
    void lateSuccessfulCallbackCannotPublishProofForAClosedConnection() {
        User gone = mock(User.class);
        Channel channel = mock(Channel.class);
        when(gone.getChannel()).thenReturn(channel);
        when(channel.isActive()).thenReturn(false);
        listener.finishVerification(gone, "Player", null, UUID.randomUUID(), Optional.of(UUID.randomUUID()));
        verify(gone).closeConnection();
        verify(gone, never()).receivePacketSilently(any());
        verify(verifier, never()).storeVerified(anyString(), any(), any());
    }

    @Test
    void successfulHandshakePublishesOnlyForItsExactSocketBeforeResuming() {
        User owner = mock(User.class);
        Channel channel = mock(Channel.class);
        InetSocketAddress address = new InetSocketAddress("127.0.0.1", 50000);
        UUID premium = UUID.randomUUID();
        when(owner.getChannel()).thenReturn(channel);
        when(channel.isActive()).thenReturn(true);
        when(owner.getAddress()).thenReturn(address);
        PacketEventsAPI<?> previous = PacketEvents.getAPI();
        PacketEventsAPI<?> api = mock(PacketEventsAPI.class, RETURNS_DEEP_STUBS);
        when(api.getServerManager().getVersion()).thenReturn(ServerVersion.V_1_21);
        PacketEvents.setAPI(api);
        try {
            listener.finishVerification(owner, "Player", ClientVersion.V_1_21, UUID.randomUUID(), Optional.of(premium));
            var order = inOrder(verifier, owner);
            order.verify(verifier).storeVerified("Player", address, premium);
            order.verify(owner).receivePacketSilently(any());
        } finally {
            PacketEvents.setAPI(previous);
        }
    }
}
