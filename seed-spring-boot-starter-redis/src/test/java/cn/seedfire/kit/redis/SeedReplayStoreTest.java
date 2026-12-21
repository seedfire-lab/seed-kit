package cn.seedfire.kit.redis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import cn.seedfire.kit.core.auth.AuthPrincipal;

class SeedReplayStoreTest {

    private StringRedisTemplate redisTemplate;
    private ValueOperations<String, String> valueOps;
    private SeedReplayStore store;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        this.redisTemplate = mock(StringRedisTemplate.class);
        this.valueOps = mock(ValueOperations.class);
        when(this.redisTemplate.opsForValue()).thenReturn(this.valueOps);
        this.store = new SeedReplayStore(this.redisTemplate, SeedRedisKeyPrefix.of("seednotify:"));
    }

    @Test
    void tryAcquireNonceUsesDefault11MinutesAndDetectsReplay() {
        when(this.valueOps.setIfAbsent("seednotify:nonce:app_01:nonce-abc", "1", SeedReplayStore.DEFAULT_NONCE_TTL))
                .thenReturn(Boolean.TRUE, Boolean.FALSE);

        assertThat(this.store.tryAcquireNonce("app_01", "nonce-abc")).isTrue();
        assertThat(this.store.tryAcquireNonce("app_01", "nonce-abc")).isFalse();
    }

    @Test
    void tryAcquireNonceRejectsColonInScopeAndOutOfRangeTtl() {
        assertThatThrownBy(() -> this.store.tryAcquireNonce("app:01", "nonce-1"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.store.tryAcquireNonce("app_01", "nonce-1", null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.store.tryAcquireNonce("app_01", "nonce-1", Duration.ofMillis(999)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.store.tryAcquireNonce("app_01", "nonce-1", Duration.ofDays(8)))
                .isInstanceOf(IllegalArgumentException.class);
        verifyNoInteractions(this.valueOps);
    }

    @Test
    void revokeTokenWritesKeyForPositiveTtlAndSkipsNonPositiveTtl() {
        this.store.revokeToken("jti-001", Duration.ofMinutes(15));
        verify(this.valueOps).set("seednotify:revoked:jwt:jti-001", "1", Duration.ofMinutes(15));

        this.store.revokeToken("jti-002", Duration.ZERO);
        this.store.revokeToken("jti-003", Duration.ofSeconds(-5));
        verify(this.valueOps).set("seednotify:revoked:jwt:jti-001", "1", Duration.ofMinutes(15));
    }

    @Test
    void revokeTokenRoundsSubMillisecondPositiveTtlUpToOneMillisecond() {
        this.store.revokeToken("jti-subms", Duration.ofNanos(500_000));
        verify(this.valueOps).set("seednotify:revoked:jwt:jti-subms", "1", Duration.ofMillis(1));
    }

    @Test
    void revokeTokenRejectsExcessiveTtlAndInvalidTokenIdEvenWhenNonPositive() {
        assertThatThrownBy(() -> this.store.revokeToken("jti-001", null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.store.revokeToken("jti-001", Duration.ofDays(31)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.store.revokeToken("bad token", Duration.ZERO))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.store.revokeToken((String) null, Duration.ofMinutes(1)))
                .isInstanceOf(IllegalArgumentException.class);
        verifyNoInteractions(this.valueOps);
    }

    @Test
    void revokePrincipalComputesRemainingPlusBufferAndSkipsAlreadyExpired() {
        Instant now = Instant.parse("2026-12-21T12:00:00Z");
        Clock fixedClock = Clock.fixed(now, ZoneOffset.UTC);

        // Active token: 120s remaining -> writes 125s (with +5s buffer)
        AuthPrincipal active = new AuthPrincipal(
                "u1", "alice", "ADMIN", "JWT", "jti-active",
                now.minusSeconds(60), now.plusSeconds(120));
        this.store.revokeToken(active, fixedClock);
        verify(this.valueOps).set("seednotify:revoked:jwt:jti-active", "1", Duration.ofSeconds(125));

        // Expired 3 seconds ago: remaining <= 0 -> must NOT write (no 2s phantom key!)
        AuthPrincipal expired = new AuthPrincipal(
                "u1", "alice", "ADMIN", "JWT", "jti-expired",
                now.minusSeconds(60), now.minusSeconds(3));
        this.store.revokeToken(expired, fixedClock);

        // Exactly at expiry: remaining == 0 -> skip
        AuthPrincipal boundary = new AuthPrincipal(
                "u1", "alice", "ADMIN", "JWT", "jti-boundary",
                now.minusSeconds(60), now);
        this.store.revokeToken(boundary, fixedClock);

        // Near max 30d: remaining == 30d -> buffer caps cleanly at 30d
        AuthPrincipal maxValid = new AuthPrincipal(
                "u1", "alice", "ADMIN", "JWT", "jti-max",
                now, now.plus(Duration.ofDays(30)));
        this.store.revokeToken(maxValid, fixedClock);
        verify(this.valueOps).set("seednotify:revoked:jwt:jti-max", "1", Duration.ofDays(30));
    }

    @Test
    void revokePrincipalRejectsNullArgumentsNullFieldsOrOver30dRemaining() {
        Instant now = Instant.parse("2026-12-21T12:00:00Z");
        Clock fixedClock = Clock.fixed(now, ZoneOffset.UTC);

        AuthPrincipal noTokenId = new AuthPrincipal("u1", "alice", "ADMIN", "JWT", null, now, now.plusSeconds(60));
        AuthPrincipal noExpireAt = new AuthPrincipal("u1", "alice", "ADMIN", "JWT", "jti-1", now, null);
        AuthPrincipal overMax = new AuthPrincipal("u1", "alice", "ADMIN", "JWT", "jti-31d", now, now.plus(Duration.ofDays(31)));

        assertThatThrownBy(() -> this.store.revokeToken((AuthPrincipal) null, fixedClock))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("principal");
        assertThatThrownBy(() -> this.store.revokeToken(noTokenId, null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("clock");
        assertThatThrownBy(() -> this.store.revokeToken(noTokenId, fixedClock))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("tokenId");
        assertThatThrownBy(() -> this.store.revokeToken(noExpireAt, fixedClock))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("expireAt");
        assertThatThrownBy(() -> this.store.revokeToken(overMax, fixedClock))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("remaining lifetime");
        verifyNoInteractions(this.valueOps);
    }

    @Test
    void isTokenRevokedChecksKeyAndFailsClosedOnRedisError() {
        assertThatThrownBy(() -> this.store.isTokenRevoked(null))
                .isInstanceOf(IllegalArgumentException.class);
        when(this.redisTemplate.hasKey("seednotify:revoked:jwt:jti-1")).thenReturn(Boolean.TRUE);
        when(this.redisTemplate.hasKey("seednotify:revoked:jwt:jti-2")).thenReturn(Boolean.FALSE);
        when(this.redisTemplate.hasKey("seednotify:revoked:jwt:jti-err"))
                .thenThrow(new QueryTimeoutException("redis down"));

        assertThat(this.store.isTokenRevoked("jti-1")).isTrue();
        assertThat(this.store.isTokenRevoked("jti-2")).isFalse();
        assertThatThrownBy(() -> this.store.isTokenRevoked("jti-err"))
                .isInstanceOf(QueryTimeoutException.class);
    }

    @Test
    void tryAcquireNonceFailClosedOnRedisError() {
        when(this.valueOps.setIfAbsent(anyString(), eq("1"), any(Duration.class)))
                .thenThrow(new QueryTimeoutException("redis down"));

        assertThatThrownBy(() -> this.store.tryAcquireNonce("app_01", "n1"))
                .isInstanceOf(QueryTimeoutException.class);
    }
}
