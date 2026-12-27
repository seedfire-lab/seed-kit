package cn.seedfire.kit.redis.lock;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.Collections;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.data.redis.core.script.RedisScript;

import cn.seedfire.kit.redis.SeedRedisKeyPrefix;

@SuppressWarnings("unchecked")
class DistributedLockTest {

    private StringRedisTemplate redisTemplate;
    private ValueOperations<String, String> valueOps;
    private DistributedLock lock;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        this.redisTemplate = mock(StringRedisTemplate.class);
        this.valueOps = mock(ValueOperations.class);
        when(this.redisTemplate.opsForValue()).thenReturn(this.valueOps);
        this.lock = new DistributedLock(this.redisTemplate, SeedRedisKeyPrefix.of("seedpay:"));
    }

    @Test
    void tryLockAcquiresAndUnlocksAtomicallyAndCloseIsIdempotent() {
        when(this.valueOps.setIfAbsent(eq("seedpay:lock:pay:order:1001"), anyString(), eq(Duration.ofSeconds(10))))
                .thenReturn(Boolean.TRUE);
        when(this.redisTemplate.execute(any(RedisScript.class), eq(Collections.singletonList("seedpay:lock:pay:order:1001")), any()))
                .thenReturn(1L);

        Optional<DistributedLock.LockHandle> acquired = this.lock.tryLock("pay:order:1001", Duration.ofSeconds(10));
        assertThat(acquired).isPresent();
        DistributedLock.LockHandle handle = acquired.get();
        assertThat(handle.lockName()).isEqualTo("pay:order:1001");
        assertThat(handle.fullKey()).isEqualTo("seedpay:lock:pay:order:1001");
        assertThat(handle.ownerToken()).isNotBlank();
        assertThat(handle.isReleased()).isFalse();

        assertThat(this.lock.unlock(handle)).isTrue();
        assertThat(handle.isReleased()).isTrue();
        // Explicit second unlock and close() must NOT hit Redis again
        assertThat(this.lock.unlock(handle)).isFalse();
        handle.close();

        verify(this.redisTemplate, times(1))
                .execute(any(RedisScript.class), eq(Collections.singletonList("seedpay:lock:pay:order:1001")), eq(handle.ownerToken()));
    }

    @Test
    void tryLockReturnsEmptyWhenContended() {
        when(this.valueOps.setIfAbsent(eq("seedpay:lock:job-1"), anyString(), eq(Duration.ofSeconds(5))))
                .thenReturn(Boolean.FALSE);

        assertThat(this.lock.tryLock("job-1", Duration.ofSeconds(5))).isEmpty();
    }

    @Test
    void tryLockUnlockAndRenewFailClosedPropagatingDataAccessException() {
        when(this.valueOps.setIfAbsent(anyString(), anyString(), any(Duration.class)))
                .thenThrow(new QueryTimeoutException("redis timeout"));

        assertThatThrownBy(() -> this.lock.tryLock("job-1", Duration.ofSeconds(5)))
                .isInstanceOf(QueryTimeoutException.class);

        when(this.valueOps.setIfAbsent(eq("seedpay:lock:job-2"), anyString(), eq(Duration.ofMillis(100))))
                .thenReturn(Boolean.TRUE);
        DistributedLock.LockHandle handle =
                this.lock.tryLock("job-2", Duration.ofMillis(100), Duration.ofSeconds(60)).orElseThrow();

        when(this.redisTemplate.execute(any(RedisScript.class), anyList(), any(), any()))
                .thenThrow(new QueryTimeoutException("renew down"));
        assertThatThrownBy(() -> this.lock.renew(handle, Duration.ofSeconds(5)))
                .isInstanceOf(QueryTimeoutException.class);

        when(this.redisTemplate.execute(any(RedisScript.class), anyList(), any()))
                .thenThrow(new QueryTimeoutException("unlock down"));
        assertThatThrownBy(() -> this.lock.unlock(handle))
                .isInstanceOf(QueryTimeoutException.class);
        assertThat(handle.isReleased()).isFalse();
    }

    @Test
    void renewChecksOwnerTokenAndReturnsFalseAfterRelease() {
        when(this.valueOps.setIfAbsent(eq("seedpay:lock:long-job"), anyString(), eq(Duration.ofSeconds(5))))
                .thenReturn(Boolean.TRUE);
        when(this.redisTemplate.execute(any(RedisScript.class), eq(Collections.singletonList("seedpay:lock:long-job")), any(), eq("15000")))
                .thenReturn(1L, 0L);

        DistributedLock.LockHandle handle = this.lock.tryLock("long-job", Duration.ofSeconds(5)).orElseThrow();
        assertThat(this.lock.renew(handle, Duration.ofSeconds(15))).isTrue();
        assertThat(this.lock.renew(handle, Duration.ofSeconds(15))).isFalse();

        when(this.redisTemplate.execute(any(RedisScript.class), eq(Collections.singletonList("seedpay:lock:long-job")), eq(handle.ownerToken())))
                .thenReturn(0L);
        assertThat(this.lock.unlock(handle)).isFalse();
        assertThat(this.lock.renew(handle, Duration.ofSeconds(15))).isFalse();
    }

    @Test
    void tryLockWithWaitRetriesAndSucceeds() {
        when(this.valueOps.setIfAbsent(eq("seedpay:lock:retry-job"), anyString(), eq(Duration.ofSeconds(5))))
                .thenReturn(Boolean.FALSE, Boolean.TRUE);

        Optional<DistributedLock.LockHandle> acquired =
                this.lock.tryLock("retry-job", Duration.ofSeconds(5), Duration.ofMillis(300));

        assertThat(acquired).isPresent();
        verify(this.valueOps, times(2)).setIfAbsent(eq("seedpay:lock:retry-job"), anyString(), eq(Duration.ofSeconds(5)));
    }

    @Test
    void tryLockWithZeroWaitDoesNotRetry() {
        when(this.valueOps.setIfAbsent(eq("seedpay:lock:no-wait"), anyString(), eq(Duration.ofSeconds(5))))
                .thenReturn(Boolean.FALSE);

        assertThat(this.lock.tryLock("no-wait", Duration.ofSeconds(5), Duration.ZERO)).isEmpty();
        verify(this.valueOps, times(1)).setIfAbsent(eq("seedpay:lock:no-wait"), anyString(), eq(Duration.ofSeconds(5)));
    }

    @Test
    void tryLockWithWaitTimesOutWhenContended() {
        when(this.valueOps.setIfAbsent(eq("seedpay:lock:busy"), anyString(), eq(Duration.ofSeconds(5))))
                .thenReturn(Boolean.FALSE);

        Optional<DistributedLock.LockHandle> acquired =
                this.lock.tryLock("busy", Duration.ofSeconds(5), Duration.ofMillis(60));
        assertThat(acquired).isEmpty();
    }

    @Test
    void tryLockWithWaitRestoresInterruptFlag() {
        when(this.valueOps.setIfAbsent(eq("seedpay:lock:int"), anyString(), eq(Duration.ofSeconds(5))))
                .thenReturn(Boolean.FALSE);

        Thread.currentThread().interrupt();
        try {
            Optional<DistributedLock.LockHandle> acquired =
                    this.lock.tryLock("int", Duration.ofSeconds(5), Duration.ofSeconds(2));
            assertThat(acquired).isEmpty();
            assertThat(Thread.currentThread().isInterrupted()).isTrue();
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void executeWithLockAndRunWithLockReleaseOnSuccessAndExceptionWithoutMasking() {
        when(this.valueOps.setIfAbsent(eq("seedpay:lock:short"), anyString(), eq(Duration.ofSeconds(5))))
                .thenReturn(Boolean.TRUE);
        when(this.redisTemplate.execute(any(RedisScript.class), anyList(), any()))
                .thenReturn(1L);

        Optional<String> result = this.lock.executeWithLock("short", Duration.ofSeconds(5), () -> "ok");
        assertThat(result).contains("ok");

        AtomicBoolean ran = new AtomicBoolean(false);
        assertThat(this.lock.runWithLock("short", Duration.ofSeconds(5), () -> ran.set(true))).isTrue();
        assertThat(ran).isTrue();

        // Even if unlock throws during close(), business exception must propagate unmasked
        when(this.redisTemplate.execute(any(RedisScript.class), anyList(), any()))
                .thenThrow(new QueryTimeoutException("unlock failed"));
        assertThatThrownBy(() -> this.lock.executeWithLock("short", Duration.ofSeconds(5), () -> {
            throw new IllegalStateException("business boom");
        }))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("business boom");
    }

    @Test
    void executeWithLockSkipsActionWhenNotAcquired() {
        when(this.valueOps.setIfAbsent(anyString(), anyString(), any(Duration.class))).thenReturn(Boolean.FALSE);
        AtomicBoolean ran = new AtomicBoolean(false);

        assertThat(this.lock.executeWithLock("busy", Duration.ofSeconds(5), () -> {
            ran.set(true);
            return "never";
        })).isEmpty();
        assertThat(this.lock.runWithLock("busy", Duration.ofSeconds(5), () -> ran.set(true))).isFalse();
        assertThat(ran).isFalse();
    }

    @Test
    void validatesDurationBounds() {
        assertThatThrownBy(() -> this.lock.tryLock("a", null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.lock.tryLock("a", Duration.ofMillis(99))).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.lock.tryLock("a", Duration.ofHours(25))).isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> this.lock.tryLock("a", Duration.ofSeconds(5), null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.lock.tryLock("a", Duration.ofSeconds(5), Duration.ofMillis(-1)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> this.lock.tryLock("a", Duration.ofSeconds(5), Duration.ofSeconds(61)))
                .isInstanceOf(IllegalArgumentException.class);

        verifyNoInteractions(this.valueOps);
    }

    @Test
    void passesExactOwnerTokenToUnlockScript() {
        ArgumentCaptor<String> tokenCaptor = ArgumentCaptor.forClass(String.class);
        when(this.valueOps.setIfAbsent(eq("seedpay:lock:cap"), tokenCaptor.capture(), eq(Duration.ofSeconds(5))))
                .thenReturn(Boolean.TRUE);
        when(this.redisTemplate.execute(any(RedisScript.class), eq(Collections.singletonList("seedpay:lock:cap")), any()))
                .thenReturn(1L);

        DistributedLock.LockHandle handle = this.lock.tryLock("cap", Duration.ofSeconds(5)).orElseThrow();
        assertThat(handle.ownerToken()).isEqualTo(tokenCaptor.getValue());
        assertThat(this.lock.unlock(handle)).isTrue();
    }
}
