package cn.seedfire.kit.redis;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.data.redis.connection.RedisPassword;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;

import cn.seedfire.kit.core.auth.AuthPrincipal;
import cn.seedfire.kit.core.id.Ulid;

/**
 * 面向真实 Redis 8 的端到端 Lua 脚本与语义集成测试。
 *
 * <p>默认离线单测不激活；仅在配置了环境变量 {@code SEED_TEST_REDIS_HOST}（GitHub Actions CI 或本地手动验证）时运行。
 * 每个用例使用独立随机前缀并在 {@link #cleanUpPrefix()} 清理，确保并发执行与重复运行零污染。
 */
@EnabledIfEnvironmentVariable(named = "SEED_TEST_REDIS_HOST", matches = ".+")
class SeedRedisLuaIntegrationTest {

    private static LettuceConnectionFactory connectionFactory;
    private static StringRedisTemplate redisTemplate;

    private SeedRedisKeyPrefix keyPrefix;
    private SeedDistributedLock lock;
    private SeedReplayStore replayStore;
    private SeedIdempotencyStore idempotencyStore;
    private SeedSlidingWindowRateLimiter rateLimiter;

    @BeforeAll
    static void initRedis() {
        String host = System.getenv("SEED_TEST_REDIS_HOST");
        String portEnv = System.getenv("SEED_TEST_REDIS_PORT");
        int port = (portEnv == null || portEnv.isBlank()) ? 6379 : Integer.parseInt(portEnv.strip());
        String password = System.getenv("SEED_TEST_REDIS_PASSWORD");

        RedisStandaloneConfiguration config = new RedisStandaloneConfiguration(host.strip(), port);
        if (password != null && !password.isBlank()) {
            config.setPassword(RedisPassword.of(password));
        }
        connectionFactory = new LettuceConnectionFactory(config);
        connectionFactory.afterPropertiesSet();

        redisTemplate = new StringRedisTemplate(connectionFactory);
        redisTemplate.afterPropertiesSet();
    }

    @AfterAll
    static void closeRedis() {
        if (connectionFactory != null) {
            connectionFactory.destroy();
        }
    }

    @BeforeEach
    void setUp() {
        String randomSuffix = Ulid.next().toLowerCase(Locale.ROOT).substring(0, 16);
        this.keyPrefix = SeedRedisKeyPrefix.of("it-" + randomSuffix + ":");
        this.lock = new SeedDistributedLock(redisTemplate, this.keyPrefix);
        this.replayStore = new SeedReplayStore(redisTemplate, this.keyPrefix);
        this.idempotencyStore = new SeedIdempotencyStore(redisTemplate, this.keyPrefix);
        this.rateLimiter = new SeedSlidingWindowRateLimiter(redisTemplate, this.keyPrefix);
    }

    @AfterEach
    void cleanUpPrefix() {
        if (redisTemplate != null && this.keyPrefix != null) {
            Set<String> keys = redisTemplate.keys(this.keyPrefix.rawPrefix() + "*");
            if (keys != null && !keys.isEmpty()) {
                redisTemplate.delete(keys);
            }
        }
    }

    @Test
    void distributedLockLuaEndToEndAndMutualExclusion() throws Exception {
        SeedDistributedLock.LockHandle handle = this.lock.tryLock("pay:order:42", Duration.ofSeconds(5)).orElseThrow();
        // Contended
        assertThat(this.lock.tryLock("pay:order:42", Duration.ofSeconds(5))).isEmpty();

        // Renew extends TTL
        assertThat(this.lock.renew(handle, Duration.ofSeconds(15))).isTrue();
        Long ttlMs = redisTemplate.getExpire(handle.fullKey(), TimeUnit.MILLISECONDS);
        assertThat(ttlMs).isNotNull().isGreaterThan(5_000L);

        // Simulate ownership loss by overwriting key directly -> renew & unlock must return false without deleting new owner
        redisTemplate.opsForValue().set(handle.fullKey(), "another-owner", Duration.ofSeconds(10));
        assertThat(this.lock.renew(handle, Duration.ofSeconds(15))).isFalse();
        assertThat(this.lock.unlock(handle)).isFalse();
        assertThat(redisTemplate.opsForValue().get(handle.fullKey())).isEqualTo("another-owner");
        redisTemplate.delete(handle.fullKey());

        // Multi-thread contention: exactly 1 winner for non-blocking tryLock
        int threads = 8;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(threads);
        AtomicInteger winners = new AtomicInteger();
        try {
            for (int i = 0; i < threads; i++) {
                pool.submit(() -> {
                    ready.countDown();
                    try {
                        start.await(5, TimeUnit.SECONDS);
                        Optional<SeedDistributedLock.LockHandle> acquired =
                                this.lock.tryLock("concurrent-job", Duration.ofSeconds(5));
                        if (acquired.isPresent()) {
                            winners.incrementAndGet();
                        }
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                    } finally {
                        done.countDown();
                    }
                });
            }
            assertThat(ready.await(5, TimeUnit.SECONDS)).isTrue();
            start.countDown();
            assertThat(done.await(5, TimeUnit.SECONDS)).isTrue();
            assertThat(winners.get()).isEqualTo(1);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void replayStoreNonceAndJwtRevocationEndToEnd() {
        assertThat(this.replayStore.tryAcquireNonce("seedgate", "nonce-001")).isTrue();
        assertThat(this.replayStore.tryAcquireNonce("seedgate", "nonce-001")).isFalse();
        assertThat(this.replayStore.tryAcquireNonce("seedops", "nonce-001")).isTrue();
        Long nonceTtlSeconds = redisTemplate.getExpire(this.keyPrefix.key("nonce", "seedgate", "nonce-001"), TimeUnit.SECONDS);
        assertThat(nonceTtlSeconds).isNotNull().isBetween(600L, 660L);

        Instant now = Instant.now();
        AuthPrincipal principal = new AuthPrincipal(
                "admin-1", "root", "SUPER_ADMIN", "JWT", "jti-live-001",
                now.minusSeconds(10), now.plusSeconds(60));
        assertThat(this.replayStore.isTokenRevoked("jti-live-001")).isFalse();
        this.replayStore.revokeToken(principal);
        assertThat(this.replayStore.isTokenRevoked("jti-live-001")).isTrue();
        Long revokedTtlSeconds = redisTemplate.getExpire(this.keyPrefix.key("revoked", "jwt", "jti-live-001"), TimeUnit.SECONDS);
        assertThat(revokedTtlSeconds).isNotNull().isBetween(55L, 66L);

        // Sub-millisecond positive TTL must succeed without Redis PX 0 error
        this.replayStore.revokeToken("jti-subms-001", Duration.ofNanos(500_000));
    }

    @Test
    void idempotencyStoreThreeStateLuaEndToEnd() {
        // 1. Acquired -> InProgress -> Renew -> Complete -> Completed replay
        SeedIdempotencyStore.IdempotencyResult first =
                this.idempotencyStore.tryStart("pay-order", "req-001", Duration.ofSeconds(10));
        assertThat(first.status()).isEqualTo(SeedIdempotencyStore.IdempotencyStatus.ACQUIRED);
        assertThat(first.ownerToken()).isNotBlank();

        SeedIdempotencyStore.IdempotencyResult concurrent =
                this.idempotencyStore.tryStart("pay-order", "req-001", Duration.ofSeconds(10));
        assertThat(concurrent.status()).isEqualTo(SeedIdempotencyStore.IdempotencyStatus.IN_PROGRESS);

        assertThat(this.idempotencyStore.renew("pay-order", "req-001", "wrong-token", Duration.ofSeconds(20))).isFalse();
        assertThat(this.idempotencyStore.renew("pay-order", "req-001", first.ownerToken(), Duration.ofSeconds(20))).isTrue();

        assertThat(this.idempotencyStore.complete(
                "pay-order", "req-001", "wrong-token", "{\"ok\":true}", Duration.ofMinutes(5))).isFalse();
        assertThat(this.idempotencyStore.complete(
                "pay-order", "req-001", first.ownerToken(), "{\"orderNo\":\"P2026\"}", Duration.ofMinutes(5))).isTrue();

        SeedIdempotencyStore.IdempotencyResult replay =
                this.idempotencyStore.tryStart("pay-order", "req-001", Duration.ofSeconds(10));
        assertThat(replay.status()).isEqualTo(SeedIdempotencyStore.IdempotencyStatus.COMPLETED);
        assertThat(replay.cachedPayload()).isEqualTo("{\"orderNo\":\"P2026\"}");
        // Once completed, renew must return false
        assertThat(this.idempotencyStore.renew("pay-order", "req-001", first.ownerToken(), Duration.ofSeconds(10))).isFalse();

        // 2. Release on retryable failure allows re-acquiring
        SeedIdempotencyStore.IdempotencyResult retryable =
                this.idempotencyStore.tryStart("pay-order", "req-002", Duration.ofSeconds(10));
        assertThat(this.idempotencyStore.release("pay-order", "req-002", "wrong")).isFalse();
        assertThat(this.idempotencyStore.release("pay-order", "req-002", retryable.ownerToken())).isTrue();

        SeedIdempotencyStore.IdempotencyResult reacquired =
                this.idempotencyStore.tryStart("pay-order", "req-002", Duration.ofSeconds(10));
        assertThat(reacquired.status()).isEqualTo(SeedIdempotencyStore.IdempotencyStatus.ACQUIRED);

        // 3. Null payload completes cleanly and replays as empty string ""
        assertThat(this.idempotencyStore.complete(
                "pay-order", "req-002", reacquired.ownerToken(), null, Duration.ofMinutes(5))).isTrue();
        SeedIdempotencyStore.IdempotencyResult emptyReplay =
                this.idempotencyStore.tryStart("pay-order", "req-002", Duration.ofSeconds(10));
        assertThat(emptyReplay.status()).isEqualTo(SeedIdempotencyStore.IdempotencyStatus.COMPLETED);
        assertThat(emptyReplay.cachedPayload()).isEmpty();
    }

    @Test
    void idempotencyStoreConcurrentAtomicityUnderRealRedis() throws Exception {
        int threads = 8;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(threads);
        AtomicInteger acquiredCount = new AtomicInteger();
        AtomicInteger inProgressCount = new AtomicInteger();
        try {
            for (int i = 0; i < threads; i++) {
                pool.submit(() -> {
                    ready.countDown();
                    try {
                        start.await(5, TimeUnit.SECONDS);
                        SeedIdempotencyStore.IdempotencyResult res =
                                this.idempotencyStore.tryStart("pay-order", "concurrent-key", Duration.ofSeconds(10));
                        if (res.status() == SeedIdempotencyStore.IdempotencyStatus.ACQUIRED) {
                            acquiredCount.incrementAndGet();
                        } else if (res.status() == SeedIdempotencyStore.IdempotencyStatus.IN_PROGRESS) {
                            inProgressCount.incrementAndGet();
                        }
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                    } finally {
                        done.countDown();
                    }
                });
            }
            assertThat(ready.await(5, TimeUnit.SECONDS)).isTrue();
            start.countDown();
            assertThat(done.await(5, TimeUnit.SECONDS)).isTrue();
            assertThat(acquiredCount.get()).isEqualTo(1);
            assertThat(inProgressCount.get()).isEqualTo(threads - 1);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void slidingWindowRateLimiterLuaEndToEndIncludingPermitsAndIpv6() throws Exception {
        String bucket = "login:2001:db8::1";
        Duration window = Duration.ofSeconds(2);

        // Acquire 3 of 5
        SeedSlidingWindowRateLimiter.RateLimitDecision d1 = this.rateLimiter.tryAcquire(bucket, 5, window, 3);
        assertThat(d1.allowed()).isTrue();
        assertThat(d1.limit()).isEqualTo(5);
        assertThat(d1.remaining()).isEqualTo(2);
        assertThat(d1.retryAfter()).isEqualTo(Duration.ZERO);

        // Request 3 when only 2 remain -> rejected, remaining must accurately be 2 (not 0), retryAfter > 0
        SeedSlidingWindowRateLimiter.RateLimitDecision d2 = this.rateLimiter.tryAcquire(bucket, 5, window, 3);
        assertThat(d2.allowed()).isFalse();
        assertThat(d2.limit()).isEqualTo(5);
        assertThat(d2.remaining()).isEqualTo(2);
        assertThat(d2.retryAfter()).isGreaterThan(Duration.ZERO).isLessThanOrEqualTo(window);

        // Acquire the remaining 2 -> allowed, remaining == 0
        SeedSlidingWindowRateLimiter.RateLimitDecision d3 = this.rateLimiter.tryAcquire(bucket, 5, window, 2);
        assertThat(d3.allowed()).isTrue();
        assertThat(d3.remaining()).isEqualTo(0);

        // Reset restores full quota immediately
        this.rateLimiter.reset(bucket);
        SeedSlidingWindowRateLimiter.RateLimitDecision d4 = this.rateLimiter.tryAcquire(bucket, 5, Duration.ofSeconds(1), 5);
        assertThat(d4.allowed()).isTrue();
        assertThat(d4.remaining()).isEqualTo(0);

        // After 1s window expires, quota is automatically recovered
        SeedSlidingWindowRateLimiter.RateLimitDecision rejectedBeforeExpiry =
                this.rateLimiter.tryAcquire(bucket, 5, Duration.ofSeconds(1), 1);
        assertThat(rejectedBeforeExpiry.allowed()).isFalse();
        assertThat(rejectedBeforeExpiry.remaining()).isEqualTo(0);
        assertThat(rejectedBeforeExpiry.retryAfter()).isGreaterThan(Duration.ZERO);

        Thread.sleep(rejectedBeforeExpiry.retryAfter().toMillis() + 50L);
        SeedSlidingWindowRateLimiter.RateLimitDecision d5 = this.rateLimiter.tryAcquire(bucket, 5, Duration.ofSeconds(1), 1);
        assertThat(d5.allowed()).isTrue();
        assertThat(d5.remaining()).isEqualTo(4);
    }

    @Test
    void slidingWindowRateLimiterConcurrentAtomicityUnderRealRedis() throws Exception {
        int threads = 10;
        long limit = 5L;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(threads);
        AtomicInteger allowedCount = new AtomicInteger();
        AtomicInteger rejectedCount = new AtomicInteger();
        try {
            for (int i = 0; i < threads; i++) {
                pool.submit(() -> {
                    ready.countDown();
                    try {
                        start.await(5, TimeUnit.SECONDS);
                        SeedSlidingWindowRateLimiter.RateLimitDecision decision =
                                this.rateLimiter.tryAcquire("concurrent:2001:db8::9", limit, Duration.ofSeconds(5), 1);
                        if (decision.allowed()) {
                            allowedCount.incrementAndGet();
                        } else {
                            rejectedCount.incrementAndGet();
                        }
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                    } finally {
                        done.countDown();
                    }
                });
            }
            assertThat(ready.await(5, TimeUnit.SECONDS)).isTrue();
            start.countDown();
            assertThat(done.await(5, TimeUnit.SECONDS)).isTrue();
            assertThat(allowedCount.get()).isEqualTo(5);
            assertThat(rejectedCount.get()).isEqualTo(5);
        } finally {
            pool.shutdownNow();
        }
    }
}
