package fr.xephi.authme.service;

import org.junit.jupiter.api.Test;

import java.util.UUID;
import java.net.InetSocketAddress;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.Mockito.mock;

/**
 * Test for {@link PremiumLoginVerifier}.
 */
class PremiumLoginVerifierTest {

    private static final InetSocketAddress OWNER = new InetSocketAddress("127.0.0.1", 50000);
    private static final InetSocketAddress OTHER = new InetSocketAddress("127.0.0.1", 50001);

    private final PremiumLoginVerifier verifier =
        new PremiumLoginVerifier(mock(MojangApiService.class), mock(BukkitService.class));

    @Test
    void shouldConsumeVerifiedUuidOnlyOnce() {
        // given
        UUID mojangUuid = UUID.randomUUID();
        verifier.storeVerified("Notch", OWNER, mojangUuid);

        // when
        UUID peeked = verifier.getVerifiedUuid("notch", OWNER);
        UUID consumed = verifier.consumeVerifiedUuid("NOTCH", OWNER);

        // then
        assertThat(peeked, equalTo(mojangUuid));
        assertThat(consumed, equalTo(mojangUuid));
        assertThat(verifier.getVerifiedUuid("Notch", OWNER), nullValue());
        assertThat(verifier.consumeVerifiedUuid("Notch", OWNER), nullValue());
    }

    @Test
    void shouldInvalidateEarlierVerificationWhenNewConnectionStartsVerifying() {
        // given
        verifier.storeVerified("Notch", OWNER, UUID.randomUUID());

        // when
        verifier.startVerification("127.0.0.1:50000", "notch", null);

        // then
        assertThat(verifier.getVerifiedUuid("Notch", OWNER), nullValue());
    }

    @Test
    void shouldRemoveVerification() {
        // given
        verifier.storeVerified("Notch", OWNER, UUID.randomUUID());

        // when
        verifier.removeVerified("NOTCH");

        // then
        assertThat(verifier.getVerifiedUuid("Notch", OWNER), nullValue());
    }

    @Test
    void unverifiedConnectionCannotBorrowOrEraseProofEvenFromTheSameIpAndName() {
        UUID premium = UUID.randomUUID();
        // The other socket may have taken the normal login path just before premium enrollment.
        verifier.storeVerified("Notch", OWNER, premium);
        assertNull(verifier.getVerifiedUuid("Notch", OTHER));
        assertNull(verifier.consumeVerifiedUuid("Notch", OTHER));
        verifier.removeVerified("Notch", OTHER);
        assertEquals(premium, verifier.consumeVerifiedUuid("Notch", OWNER));
    }

    @Test
    void startingAnotherHandshakeCannotInvalidateTheOwnersProof() {
        UUID premium = UUID.randomUUID();
        verifier.storeVerified("Notch", OWNER, premium);
        verifier.startVerification("127.0.0.1:50001", "notch", null);
        assertEquals(premium, verifier.getVerifiedUuid("Notch", OWNER));
        assertNull(verifier.getVerifiedUuid("Notch", OTHER));
    }

    @Test
    void sameNameConnectionsHaveIndependentSingleUseGrants() {
        UUID first = UUID.randomUUID();
        UUID second = UUID.randomUUID();
        verifier.storeVerified("Notch", OWNER, first);
        verifier.storeVerified("Notch", OTHER, second);
        assertEquals(first, verifier.consumeVerifiedUuid("Notch", OWNER));
        assertEquals(second, verifier.consumeVerifiedUuid("Notch", OTHER));
    }

    @Test
    void missingOrUnresolvedSocketNeverFallsBackToANameOnlyLookup() {
        verifier.storeVerified("Notch", OWNER, UUID.randomUUID());
        assertNull(verifier.getVerifiedUuid("Notch", null));
        assertNull(verifier.consumeVerifiedUuid("Notch", null));
        assertNull(verifier.getVerifiedUuid("Notch", InetSocketAddress.createUnresolved("127.0.0.1", 50000)));
        assertThrows(IllegalArgumentException.class, () -> verifier.storeVerified("Notch", null, UUID.randomUUID()));
        assertNotNull(verifier.getVerifiedUuid("Notch", OWNER));
    }

    @Test
    void expiredSocketProofCannotBeUsedOrConsumed() {
        AtomicLong clock = new AtomicLong(1000);
        PremiumLoginVerifier timed = new PremiumLoginVerifier(mock(MojangApiService.class),
            mock(BukkitService.class), clock::get);
        timed.storeVerified("Notch", OWNER, UUID.randomUUID());
        clock.addAndGet(60001);
        assertNull(timed.getVerifiedUuid("Notch", OWNER));
        assertNull(timed.consumeVerifiedUuid("Notch", OWNER));
    }
}
