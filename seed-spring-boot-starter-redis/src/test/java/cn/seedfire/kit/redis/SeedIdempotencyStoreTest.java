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

class SeedIdempotencyStoreTest {

    private StringRedisTemplate redisTemplate;
    private SeedIdempotencyStore store;

    @BeforeEach
    void setUp() {
        this.redisTemplate = mock(StringRedisTemplate.class);
        this.store = new SeedIdempotencyStore(this.redisTemplate, SeedRedisKeyPrefix.of("seedpay:"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void tryStartMapsAllThreeStatesAccurately() {
        List<String> keyList = Collections.singletonList("seedpay:idem:order:req-001");
        when(this.redisTemplate.execute(any(RedisScript.class), eq(keyList), any(), eq("30000")))
                .thenReturn(
                        List.of("ACQUIRED", ""),
                        List.of("IN_PROGRESS", ""),
                        List.of("COMPLETED", "{\"orderId\":\"O123\"}"),
                        List.of("COMPLETED", ""));

        SeedIdempotencyStore.IdempotencyResult r1 = this.store.tryStart("order", "req-001", Duration.ofSeconds(30));
        assertThat(r1.status()).isEqualTo(SeedIdempotencyStore.IdempotencyStatus.ACQUIRED);
        assertThat(r1.ownerToken()).isNotBlank();
        assertThat(r1.cachedPayload()).isNull();

        SeedIdempotencyStore.IdempotencyResult r2 = this.store.tryStart("order", "req-001", Duration.ofSeconds(30));
        assertThat(r2.status()).isEqualTo(SeedIdempotencyStore.IdempotencyStatus.IN_PROGRESS);
        assertThat(r2.ownerToken()).isNull();
        assertThat(r2.cachedPayload()).isNull();

        SeedIdempotencyStore.IdempotencyResult r3 = this.store.tryStart("order", "req-001", Duration.ofSeconds(30));
        assertThat(r3.status()).isEqualTo(SeedIdempotencyStore.IdempotencyStatus.COMPLETED);
        assertThat(r3.ownerToken()).isNull();
        assertThat(r3.cachedPayload()).isEqualTo("{\"orderId\":\"O123\"}");

        SeedIdempotencyStore.IdempotencyResult r4 = this.store.tryStart("order", "req-001", Duration.ofSeconds(30));
        assertThat(r4.status()).isEqualTo(SeedIdempotencyStore.IdempotencyStatus.COMPLETED);
        assertThat(r4.cachedPayload()).isEmpty();
    }

    @Test
    @SuppressWarnings("unchecked")
    void renewCompleteAndReleaseSendExpectedProtocolValues() {
        List<String> keyList = Collections.singletonList("seedpay:idem:order:req:002");
        when(this.redisTemplate.execute(any(RedisScript.class), eq(keyList), eq("P:tok1"), eq("60000")))
                .thenReturn(1L);
        when(this.redisTemplate.execute(any(RedisScript.class), eq(keyList), eq("P:tok1"), eq("C:{\"ok\":true}"), eq("3600000")))
                .thenReturn(1L);
        when(this.redisTemplate.execute(any(RedisScript.class), eq(keyList), eq("P:tok1"), eq("C:"), eq("3600000")))
                .thenReturn(0L);
        when(this.redisTemplate.execute(any(RedisScript.class), eq(keyList), eq("P:tok1")))
                .thenReturn(1L);

        assertThat(this.store.renew("order", "req:002", "tok1", Duration.ofSeconds(60))).isTrue();
        assertThat(this.store.complete("order", "req:002", "tok1", "{\"ok\":true}", Duration.ofHours(1))).isTrue();
        // Null payload normalized to "" -> "C:"
        assertThat(this.store.complete("order", "req:002", "tok1", null, Duration.ofHours(1))).isFalse();
        assertThat(this.store.release("order", "req:002", "tok1")).isTrue();

        verify(this.redisTemplate).execute(any(RedisScript.class), eq(keyList), eq("P:tok1"), eq("C:"), eq("3600000"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void enforcesUtf8ByteLimitForResultPayload() {
        // Exact 65536 bytes (allowed) vs 65537 ASCII bytes & 65538 multi-byte CJK bytes (rejected)
        String exactLimit = "火".repeat(21_845) + "a";
        String overByOneAscii = "a".repeat(65_537);
        String overByMultiByte = "火".repeat(21_846);

        assertThatThrownBy(() -> this.store.complete("order", "k1", "tok1", overByOneAscii, Duration.ofMinutes(5)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("65536");
        assertThatThrownBy(() -> this.store.complete("order", "k1", "tok1", overByMultiByte, Duration.ofMinutes(5)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("65536");
        verifyNoInteractions(this.redisTemplate);

        when(this.redisTemplate.execute(any(RedisScript.class), anyList(), any(), any(), any())).thenReturn(1L);
        assertThat(this.store.complete("order", "k1", "tok1", exactLimit, Duration.ofMinutes(5))).isTrue();
    }

    @Test
    @SuppressWarnings("unchecked")
    void throwsOnUnexpectedLuaStatusAndPropagatesRenewFalse() {
        when(this.redisTemplate.execute(any(RedisScript.class), anyList(), any(), any()))
                .thenReturn(List.of("UNKNOWN", ""))
                .thenReturn(0L);

        assertThatThrownBy(() -> this.store.tryStart("order", "k1", Duration.ofSeconds(10)))
                .isInstanceOf(IllegalStateException.class);
        assertThat(this.store.renew("order", "k1", "tok1", Duration.ofSeconds(10))).isFalse();
    }

    @Test
    void validatesScopeTokenAndDurationBounds() {
        assertThatThrownBy(() -> this.store.tryStart("bad:scope", "k1", Duration.ofSeconds(10)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.store.tryStart("order", "k1", Duration.ofMillis(500)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.store.tryStart("order", "k1", Duration.ofHours(2)))
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> this.store.renew("order", "k1", "   ", Duration.ofSeconds(10)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.store.complete("order", "k1", null, "ok", Duration.ofMinutes(1)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.store.complete("order", "k1", "tok1", "ok", Duration.ofMillis(500)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.store.complete("order", "k1", "tok1", "ok", Duration.ofDays(31)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.store.release("order", "k1", ""))
                .isInstanceOf(IllegalArgumentException.class);

        verifyNoInteractions(this.redisTemplate);
    }

    @Test
    @SuppressWarnings("unchecked")
    void failsClosedOnRedisException() {
        when(this.redisTemplate.execute(any(RedisScript.class), anyList(), any(), any()))
                .thenThrow(new QueryTimeoutException("redis down"));

        assertThatThrownBy(() -> this.store.tryStart("order", "k1", Duration.ofSeconds(10)))
                .isInstanceOf(QueryTimeoutException.class);
    }
}
