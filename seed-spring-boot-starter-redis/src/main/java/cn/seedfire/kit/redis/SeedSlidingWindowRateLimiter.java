package cn.seedfire.kit.redis;

import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;

import cn.seedfire.kit.core.id.Ulid;

/**
 * 基于 Redis 服务端 {@code TIME} 与 {@code ZSET} 的原子滑动窗口频控器（Key 归属 {@code <prefix>rl:<bucket>}）。
 *
 * <p><b>适用边界与特性</b>：
 * <ul>
 *   <li>适用于中低频、高精确度的治理场景（登录防爆破、短信/邮件频控、告警静默与风暴窗口、管理接口限流），
 *       {@code bucket} 允许含 {@code :} 天然兼容 IPv6 地址；数万 QPS 级边缘流量限流由 {@code SeedGate} 令牌桶承担；
 *       若 {@code bucket} 拼接不可信外部输入（如未清洗的 {@code X-Forwarded-For} 或登录 {@code username}），调用方须先经白名单校验或短哈希清洗，避免含空白/通配符触发 {@link IllegalArgumentException} 演变为 500；</li>
 *   <li>采用 Redis 服务端 {@code TIME}，彻底消除多节点集群时钟漂移；</li>
 *   <li>支持 {@code permits > 1} 的精确 {@code remaining} 与 {@code retryAfter} 计算；严格 fail-closed，Redis 异常原样透出 {@code DataAccessException}；</li>
 *   <li>同一 {@code bucket} 的 {@code limit} 与 {@code window} 必须保持稳定；若需多档限流策略（如分钟级与小时级双窗口），应使用不同 {@code bucket} 标识（如 {@code login:1m:<ip>} 与 {@code login:1h:<ip>}）。</li>
 * </ul>
 */
public class SeedSlidingWindowRateLimiter {

    /** 滑动窗口时长下界（1 秒）。 */
    public static final Duration MIN_WINDOW = Duration.ofSeconds(1);

    /** 滑动窗口时长上界（24 小时）。 */
    public static final Duration MAX_WINDOW = Duration.ofHours(24);

    /** 单次请求允许扣减的最大配额数（防单次调用写爆 ZSET）。 */
    public static final int MAX_PERMITS = 100;

    @SuppressWarnings("rawtypes")
    private static final DefaultRedisScript<List> SLIDING_WINDOW_SCRIPT = new DefaultRedisScript<>(
            "local t = redis.call('TIME') "
                    + "local nowMs = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000) "
                    + "local windowMs = tonumber(ARGV[1]) "
                    + "local limit = tonumber(ARGV[2]) "
                    + "local permits = tonumber(ARGV[3]) "
                    + "local memberPrefix = ARGV[4] "
                    + "redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', nowMs - windowMs) "
                    + "local current = tonumber(redis.call('ZCARD', KEYS[1])) "
                    + "if current + permits <= limit then "
                    + "  for i = 1, permits do "
                    + "    redis.call('ZADD', KEYS[1], nowMs, memberPrefix .. ':' .. i) "
                    + "  end "
                    + "  redis.call('PEXPIRE', KEYS[1], windowMs) "
                    + "  return {1, limit - current - permits, 0} "
                    + "else "
                    + "  local remaining = math.max(0, limit - current) "
                    + "  local idx = current + permits - limit - 1 "
                    + "  local oldest = redis.call('ZRANGE', KEYS[1], idx, idx, 'WITHSCORES') "
                    + "  local retryAfterMs = windowMs "
                    + "  if oldest and oldest[2] then "
                    + "    retryAfterMs = math.max(1, tonumber(oldest[2]) + windowMs - nowMs) "
                    + "  end "
                    + "  return {0, remaining, retryAfterMs} "
                    + "end",
            List.class);

    private final StringRedisTemplate redisTemplate;
    private final SeedRedisKeyPrefix keyPrefix;

    public SeedSlidingWindowRateLimiter(StringRedisTemplate redisTemplate, SeedRedisKeyPrefix keyPrefix) {
        this.redisTemplate = Objects.requireNonNull(redisTemplate, "redisTemplate must not be null");
        this.keyPrefix = Objects.requireNonNull(keyPrefix, "keyPrefix must not be null");
    }

    /**
     * 滑动窗口限流决策结果（由 Lua 返回的 3 元组 {@code {allowed, remaining, retryAfterMs}} 与入参 {@code limit} 映射而成）。
     *
     * @param allowed    是否允许放行
     * @param limit      窗口配额上限
     * @param remaining  窗口内剩余可用配额（放行后或被拒时的真实余量）
     * @param retryAfter 放行时为 {@link Duration#ZERO}；被拒时为凑够本次 {@code permits} 的精确建议等待时长
     */
    public record RateLimitDecision(
            boolean allowed,
            long limit,
            long remaining,
            Duration retryAfter
    ) {
        public RateLimitDecision {
            Objects.requireNonNull(retryAfter, "retryAfter must not be null");
        }
    }

    /** 尝试申请 1 个窗口配额。 */
    public RateLimitDecision tryAcquire(String bucket, long limit, Duration window) {
        return tryAcquire(bucket, limit, window, 1);
    }

    /**
     * 尝试申请 {@code permits} 个窗口配额。
     *
     * @param bucket  限流桶标识（允许含 {@code :}，如 {@code "login:2001:db8::1"}）
     * @param limit   窗口内允许的最大总配额（须 {@code >= 1}）
     * @param window  滑动窗口时长（须在 {@code [1s, 24h]}）
     * @param permits 本次申请配额数（须在 {@code [1, min(limit, 100)]}）
     */
    public RateLimitDecision tryAcquire(String bucket, long limit, Duration window, int permits) {
        if (limit < 1L) {
            throw new IllegalArgumentException("limit must be >= 1: " + limit);
        }
        if (window == null || window.compareTo(MIN_WINDOW) < 0 || window.compareTo(MAX_WINDOW) > 0) {
            throw new IllegalArgumentException(
                    "window must be between " + MIN_WINDOW + " and " + MAX_WINDOW + ": " + window);
        }
        long maxPermits = Math.min(limit, MAX_PERMITS);
        if (permits < 1 || permits > maxPermits) {
            throw new IllegalArgumentException("permits must be between 1 and " + maxPermits + ": " + permits);
        }

        String fullKey = this.keyPrefix.key("rl", bucket);
        List<?> raw = this.redisTemplate.execute(
                SLIDING_WINDOW_SCRIPT,
                Collections.singletonList(fullKey),
                Long.toString(window.toMillis()),
                Long.toString(limit),
                Integer.toString(permits),
                Ulid.next());
        if (raw == null || raw.size() < 3) {
            throw new IllegalStateException("Unexpected Redis Lua result for rate limiter on key: " + fullKey);
        }
        boolean allowed = toLong(raw.get(0)) == 1L;
        long remaining = Math.max(0L, toLong(raw.get(1)));
        long retryAfterMs = Math.max(0L, toLong(raw.get(2)));
        return new RateLimitDecision(
                allowed,
                limit,
                remaining,
                allowed ? Duration.ZERO : Duration.ofMillis(retryAfterMs));
    }

    /** 清空指定限流桶的滑动窗口记录（如用户登录成功后重置防爆破失败计数）。 */
    public void reset(String bucket) {
        String fullKey = this.keyPrefix.key("rl", bucket);
        this.redisTemplate.delete(fullKey);
    }

    private static long toLong(Object value) {
        if (value instanceof Number num) {
            return num.longValue();
        }
        if (value instanceof String str) {
            return Long.parseLong(str);
        }
        throw new IllegalStateException("Unexpected numeric Lua element: " + value);
    }
}
