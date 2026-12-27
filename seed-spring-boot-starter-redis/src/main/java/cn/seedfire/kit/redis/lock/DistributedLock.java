package cn.seedfire.kit.redis.lock;

import java.time.Duration;
import java.util.Collections;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;

import cn.seedfire.kit.core.id.Ulid;
import cn.seedfire.kit.redis.SeedRedisKeyPrefix;

/**
 * 基于 {@code SET NX PX} 与原子 Lua 脚本的无状态 Redis 分布式锁（Key 归属 {@code <prefix>lock:<lockName>}）。
 *
 * <p><b>安全与一致性契约</b>：
 * <ul>
 *   <li><b>严格 Fail-Closed</b>：Redis 连接/超时/脚本执行异常原样向上透出 Spring {@code DataAccessException}，
 *       绝不静默返回 {@link Optional#empty()} 或 {@code false}；不对写操作做隐式重试；</li>
 *   <li><b>防误删与显式续租</b>：每次加锁签发唯一 {@link Ulid} {@code ownerToken}，解锁与续租均走单 Key Lua 原子比对；
 *       不启隐蔽后台看门狗线程，{@link #executeWithLock} / {@link #runWithLock} 与 {@link Locked}
 *       <b>仅适用于耗时远小于 {@code leaseTime} 的短任务</b>，长任务须使用 {@link #tryLock} 配合显式周期
 *       {@link #renew(LockHandle, Duration)}，且 {@code renew} 返回 {@code false} 时须立即中止后续操作；</li>
 *   <li><b>资金一致性边界</b>：Redis 单主 {@code SET NX PX} 属于并发效率与调度协调锁，在主从异步切换下非强一致，
 *       涉钱业务（支付/退款/核销）终态防重仍须以 PostgreSQL 唯一约束与事务状态机为唯一真相源。</li>
 * </ul>
 *
 * @since 0.5.2
 */
public class DistributedLock {

    /** 允许的最小租约时长（100ms）。 */
    public static final Duration MIN_LEASE_TIME = Duration.ofMillis(100);

    /** 允许的最大租约时长（24h）。 */
    public static final Duration MAX_LEASE_TIME = Duration.ofHours(24);

    /** {@link #tryLock(String, Duration, Duration)} 允许的最大等待时长（60s）。 */
    public static final Duration MAX_WAIT_TIME = Duration.ofSeconds(60);

    private static final Logger log = LoggerFactory.getLogger(DistributedLock.class);
    private static final long MIN_RETRY_SLEEP_MS = 20L;
    private static final long MAX_RETRY_SLEEP_MS_EXCLUSIVE = 51L;

    private static final DefaultRedisScript<Long> UNLOCK_SCRIPT = new DefaultRedisScript<>(
            "if redis.call('GET', KEYS[1]) == ARGV[1] then "
                    + "return redis.call('DEL', KEYS[1]) "
                    + "else return 0 end",
            Long.class);

    private static final DefaultRedisScript<Long> RENEW_SCRIPT = new DefaultRedisScript<>(
            "if redis.call('GET', KEYS[1]) == ARGV[1] then "
                    + "return redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[2])) "
                    + "else return 0 end",
            Long.class);

    private final StringRedisTemplate redisTemplate;
    private final SeedRedisKeyPrefix keyPrefix;

    public DistributedLock(StringRedisTemplate redisTemplate, SeedRedisKeyPrefix keyPrefix) {
        this.redisTemplate = Objects.requireNonNull(redisTemplate, "redisTemplate must not be null");
        this.keyPrefix = Objects.requireNonNull(keyPrefix, "keyPrefix must not be null");
    }

    /**
     * 分布式锁持有句柄（实现 {@link AutoCloseable}，支持 {@code try-with-resources}）。
     *
     * <p>内置本地 {@code released} 标志：显式调用 {@link #unlock(LockHandle)} 后再触发 {@link #close()} 时幂等跳过，
     * 不重复访问 Redis 亦不打无意义 {@code WARN}；{@link #close()} 遇异常仅记录 {@code WARN}，不覆盖业务主异常。
     * 若显式解锁因网络抖动发生响应丢失，{@link #close()} 虽会再次尝试解锁，但 Lua 按 {@code ownerToken} 比对天然幂等安全，不会误删他人锁。
     */
    public static final class LockHandle implements AutoCloseable {

        private final String lockName;
        private final String fullKey;
        private final String ownerToken;
        private final DistributedLock lock;
        private final AtomicBoolean released = new AtomicBoolean(false);

        private LockHandle(String lockName, String fullKey, String ownerToken, DistributedLock lock) {
            this.lockName = lockName;
            this.fullKey = fullKey;
            this.ownerToken = ownerToken;
            this.lock = lock;
        }

        /** 返回业务锁名称。 */
        public String lockName() {
            return this.lockName;
        }

        /** 返回带命名空间前缀的完整 Redis Key。 */
        public String fullKey() {
            return this.fullKey;
        }

        /** 返回本次加锁签发的唯一持有者令牌。 */
        public String ownerToken() {
            return this.ownerToken;
        }

        /** 是否已在本地标记为已释放。 */
        public boolean isReleased() {
            return this.released.get();
        }

        private void markReleased() {
            this.released.set(true);
        }

        @Override
        public void close() {
            if (this.released.get()) {
                return;
            }
            try {
                this.lock.unlock(this);
            } catch (RuntimeException ex) {
                log.warn("Failed to release Redis distributed lock on close (key={})", this.fullKey, ex);
            }
        }
    }

    /**
     * 非阻塞尝试获取锁（立即返回）。
     *
     * @param lockName  锁名称（允许含 {@code :} 复合键，不可为空或含空白/通配符）
     * @param leaseTime 租约有效期（须在 {@code [100ms, 24h]}）
     */
    public Optional<LockHandle> tryLock(String lockName, Duration leaseTime) {
        validateLeaseTime(leaseTime);
        String fullKey = this.keyPrefix.key("lock", lockName);
        String ownerToken = Ulid.next();
        Boolean acquired = this.redisTemplate.opsForValue().setIfAbsent(fullKey, ownerToken, leaseTime);
        if (Boolean.TRUE.equals(acquired)) {
            return Optional.of(new LockHandle(lockName, fullKey, ownerToken, this));
        }
        return Optional.empty();
    }

    /**
     * 在有界等待窗口内轮询尝试获取锁（基于单调时钟 {@link System#nanoTime()} 与随机退避抖动）。
     *
     * @param lockName  锁名称
     * @param leaseTime 租约有效期（须在 {@code [100ms, 24h]}）
     * @param waitTime  最大等待时长（须在 {@code [0, 60s]}，{@code 0} 等价于非阻塞 {@link #tryLock(String, Duration)}）
     */
    public Optional<LockHandle> tryLock(String lockName, Duration leaseTime, Duration waitTime) {
        validateLeaseTime(leaseTime);
        validateWaitTime(waitTime);

        Optional<LockHandle> immediate = tryLock(lockName, leaseTime);
        if (immediate.isPresent() || waitTime.isZero()) {
            return immediate;
        }

        long deadlineNanos = System.nanoTime() + waitTime.toNanos();
        while (true) {
            long remainingNanos = deadlineNanos - System.nanoTime();
            if (remainingNanos <= 0L) {
                return Optional.empty();
            }
            long jitterMs = ThreadLocalRandom.current().nextLong(MIN_RETRY_SLEEP_MS, MAX_RETRY_SLEEP_MS_EXCLUSIVE);
            long remainingMs = Math.max(1L, TimeUnit.NANOSECONDS.toMillis(remainingNanos));
            long sleepMs = Math.min(jitterMs, remainingMs);
            try {
                Thread.sleep(sleepMs);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                return Optional.empty();
            }
            Optional<LockHandle> retry = tryLock(lockName, leaseTime);
            if (retry.isPresent()) {
                return retry;
            }
        }
    }

    /**
     * 原子比对 {@code ownerToken} 后安全释放锁；仅当 Redis 确认成功删除当前持有者锁时返回 {@code true}。
     */
    public boolean unlock(LockHandle handle) {
        Objects.requireNonNull(handle, "handle must not be null");
        if (handle.isReleased()) {
            return false;
        }
        Long deleted = this.redisTemplate.execute(
                UNLOCK_SCRIPT,
                Collections.singletonList(handle.fullKey()),
                handle.ownerToken());
        handle.markReleased();
        return Long.valueOf(1L).equals(deleted);
    }

    /**
     * 原子比对 {@code ownerToken} 后显式续租；返回 {@code false} 表示已失去锁所有权，调用方须立即中止后续敏感操作。
     */
    public boolean renew(LockHandle handle, Duration leaseTime) {
        Objects.requireNonNull(handle, "handle must not be null");
        validateLeaseTime(leaseTime);
        if (handle.isReleased()) {
            return false;
        }
        Long renewed = this.redisTemplate.execute(
                RENEW_SCRIPT,
                Collections.singletonList(handle.fullKey()),
                handle.ownerToken(),
                Long.toString(leaseTime.toMillis()));
        return Long.valueOf(1L).equals(renewed);
    }

    /**
     * 短任务加锁执行模板：抢到锁则执行 {@code action} 并在 {@code finally} 释放（若 {@code action} 返回 {@code null} 亦返回空 {@link Optional}）。
     *
     * <p><b>适用边界</b>：仅限耗时远小于 {@code leaseTime} 的短任务；长任务请使用 {@link #tryLock} + 显式 {@link #renew}。
     */
    public <T> Optional<T> executeWithLock(String lockName, Duration leaseTime, Supplier<T> action) {
        Objects.requireNonNull(action, "action must not be null");
        Optional<LockHandle> acquired = tryLock(lockName, leaseTime);
        if (acquired.isEmpty()) {
            return Optional.empty();
        }
        try (LockHandle ignored = acquired.get()) {
            return Optional.ofNullable(action.get());
        }
    }

    /**
     * 定时任务防重快捷模板：抢到锁执行 {@code action} 并返回 {@code true}；未抢到直接跳过返回 {@code false}。
     *
     * <p><b>适用边界</b>：仅限耗时远小于 {@code leaseTime} 的短任务。
     */
    public boolean runWithLock(String lockName, Duration leaseTime, Runnable action) {
        Objects.requireNonNull(action, "action must not be null");
        Optional<LockHandle> acquired = tryLock(lockName, leaseTime);
        if (acquired.isEmpty()) {
            return false;
        }
        try (LockHandle ignored = acquired.get()) {
            action.run();
            return true;
        }
    }

    static void validateLeaseTime(Duration leaseTime) {
        if (leaseTime == null || leaseTime.compareTo(MIN_LEASE_TIME) < 0 || leaseTime.compareTo(MAX_LEASE_TIME) > 0) {
            throw new IllegalArgumentException(
                    "leaseTime must be between " + MIN_LEASE_TIME + " and " + MAX_LEASE_TIME + ": " + leaseTime);
        }
    }

    static void validateWaitTime(Duration waitTime) {
        if (waitTime == null || waitTime.isNegative() || waitTime.compareTo(MAX_WAIT_TIME) > 0) {
            throw new IllegalArgumentException(
                    "waitTime must be between 0 and " + MAX_WAIT_TIME + ": " + waitTime);
        }
    }
}
