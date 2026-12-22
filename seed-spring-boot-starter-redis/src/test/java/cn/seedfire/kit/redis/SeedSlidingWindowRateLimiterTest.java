package cn.seedfire.kit.redis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.Collections;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;

class SeedSlidingWindowRateLimiterTest {

    private StringRedisTemplate redisTemplate;
    private SeedSlidingWindowRateLimiter limiter;

    @BeforeEach
    void setUp() {
        this.redisTemplate = mock(StringRedisTemplate.class);
        this.limiter = new SeedSlidingWindowRateLimiter(this.redisTemplate, SeedRedisKeyPrefix.of("seednotify:"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void mapsAllowedAndRejectedThreeTupleDecisionsIncludingIpv6Bucket() {
        List<String> keyList = Collections.singletonList("seednotify:rl:login:2001:db8::1");
        when(this.redisTemplate.execute(any(RedisScript.class), eq(keyList), eq("60000"), eq("5"), eq("1"), any()))
                .thenReturn(List.of(1L, 4L, 0L));
        when(this.redisTemplate.execute(any(RedisScript.class), eq(keyList), eq("60000"), eq("5"), eq("3"), any()))
                .thenReturn(List.of(0L, 2L, 1750L));

        SeedSlidingWindowRateLimiter.RateLimitDecision allowed =
                this.limiter.tryAcquire("login:2001:db8::1", 5, Duration.ofMinutes(1));
        assertThat(allowed.allowed()).isTrue();
        assertThat(allowed.limit()).isEqualTo(5);
        assertThat(allowed.remaining()).isEqualTo(4);
        assertThat(allowed.retryAfter()).isEqualTo(Duration.ZERO);

        SeedSlidingWindowRateLimiter.RateLimitDecision rejected =
                this.limiter.tryAcquire("login:2001:db8::1", 5, Duration.ofMinutes(1), 3);
        assertThat(rejected.allowed()).isFalse();
        assertThat(rejected.limit()).isEqualTo(5);
        assertThat(rejected.remaining()).isEqualTo(2);
        assertThat(rejected.retryAfter()).isEqualTo(Duration.ofMillis(1750));
    }

    @Test
    @SuppressWarnings("unchecked")
    void handlesFullQuotaAcquireZeroRemainingRejectAndUnexpectedLuaResults() {
        List<String> keyList = Collections.singletonList("seednotify:rl:burst");
        when(this.redisTemplate.execute(any(RedisScript.class), eq(keyList), eq("10000"), eq("5"), eq("5"), any()))
                .thenReturn(List.of("1", "0", "0"), List.of(0L, 0L, 500L));

        SeedSlidingWindowRateLimiter.RateLimitDecision full =
                this.limiter.tryAcquire("burst", 5, Duration.ofSeconds(10), 5);
        assertThat(full.allowed()).isTrue();
        assertThat(full.remaining()).isEqualTo(0);
        assertThat(full.retryAfter()).isEqualTo(Duration.ZERO);

        SeedSlidingWindowRateLimiter.RateLimitDecision exhausted =
                this.limiter.tryAcquire("burst", 5, Duration.ofSeconds(10), 5);
        assertThat(exhausted.allowed()).isFalse();
        assertThat(exhausted.remaining()).isEqualTo(0);
        assertThat(exhausted.retryAfter()).isEqualTo(Duration.ofMillis(500));

        when(this.redisTemplate.execute(any(RedisScript.class), eq(keyList), eq("10000"), eq("5"), eq("1"), any()))
                .thenReturn(List.of(1L), List.of(new Object(), 0L, 0L));
        assertThatThrownBy(() -> this.limiter.tryAcquire("burst", 5, Duration.ofSeconds(10)))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> this.limiter.tryAcquire("burst", 5, Duration.ofSeconds(10)))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void resetDeletesNamespacedBucketKey() {
        this.limiter.reset("login:2001:db8::1");
        verify(this.redisTemplate).delete("seednotify:rl:login:2001:db8::1");
    }

    @Test
    void validatesLimitWindowAndPermitsBounds() {
        assertThatThrownBy(() -> this.limiter.tryAcquire("b1", 0, Duration.ofSeconds(10)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.limiter.tryAcquire("b1", 5, null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.limiter.tryAcquire("b1", 5, Duration.ofMillis(999)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.limiter.tryAcquire("b1", 5, Duration.ofHours(25)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.limiter.tryAcquire("b1", 5, Duration.ofSeconds(10), 0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.limiter.tryAcquire("b1", 5, Duration.ofSeconds(10), 6))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.limiter.tryAcquire("b1", 500, Duration.ofSeconds(10), 101))
                .isInstanceOf(IllegalArgumentException.class);
        verifyNoInteractions(this.redisTemplate);
    }

    @Test
    @SuppressWarnings("unchecked")
    void failsClosedOnRedisException() {
        when(this.redisTemplate.execute(any(RedisScript.class), anyList(), any(), any(), any(), any()))
                .thenThrow(new QueryTimeoutException("redis down"));

        assertThatThrownBy(() -> this.limiter.tryAcquire("b1", 5, Duration.ofSeconds(10)))
                .isInstanceOf(QueryTimeoutException.class);
    }
}
