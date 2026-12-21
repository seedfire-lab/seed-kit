package cn.seedfire.kit.redis;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;

import cn.seedfire.kit.core.id.Ulid;

/**
 * 基于单 Key 原子 Lua 的三态业务幂等存储（Key 归属 {@code <prefix>idem:<scope>:<idempotencyKey>}）。
 *
 * <p>适用于下单并发挡板、Webhook 回调幂等与开放 API {@code Idempotency-Key} 短期结果正缓存，内部值协议为：
 * {@code P:<ownerToken>}（处理中）与 {@code C:<payload>}（已完成）。
 *
 * <p><b>一致性与异常边界</b>：
 * <ul>
 *   <li><b>非涉钱终态真相源</b>：Redis 幂等存储仅作高频并发挡板与短期正缓存，主从切换/重启丢 Key 时不提供强一致保障，
 *       涉钱业务（支付单/退款单/核销）终态防重仍须以 PostgreSQL 唯一约束与幂等表为准；</li>
 *   <li><b>严格 Fail-Closed</b>：Redis 异常原样向上透出 {@code DataAccessException}；</li>
 *   <li><b>{@link #renew} 返回 {@code false} 处置契约</b>：表示 {@code processingTtl} 已过期、记录已完成/已释放或所有权已丢失，
 *       调用方应立即中止后续敏感操作并记录告警；</li>
 *   <li><b>{@link #complete} 返回 {@code false} 处置契约</b>：表示 {@code processingTtl} 已过期或状态被覆盖，
 *       调用方应记录 {@code WARN}/告警日志，<b>绝不因此回滚已经提交成功的数据库或下游资金事务</b>。</li>
 * </ul>
 */
public class SeedIdempotencyStore {

    /** {@code PROCESSING} 态 TTL 下界（1 秒）。 */
    public static final Duration MIN_PROCESSING_TTL = Duration.ofSeconds(1);

    /** {@code PROCESSING} 态 TTL 上界（1 小时）。 */
    public static final Duration MAX_PROCESSING_TTL = Duration.ofHours(1);

    /** {@code COMPLETED} 态结果保留 TTL 下界（1 秒）。 */
    public static final Duration MIN_RETENTION_TTL = Duration.ofSeconds(1);

    /** {@code COMPLETED} 态结果保留 TTL 上界（30 天）。 */
    public static final Duration MAX_RETENTION_TTL = Duration.ofDays(30);

    /** 幂等正缓存结果载荷最大 UTF-8 字节数（64 KB）。 */
    public static final int MAX_PAYLOAD_UTF8_BYTES = 65_536;

    private static final String PREFIX_PROCESSING = "P:";
    private static final String PREFIX_COMPLETED = "C:";

    @SuppressWarnings("rawtypes")
    private static final DefaultRedisScript<List> TRY_START_SCRIPT = new DefaultRedisScript<>(
            "local val = redis.call('GET', KEYS[1]) "
                    + "if not val then "
                    + "  redis.call('SET', KEYS[1], ARGV[1], 'PX', tonumber(ARGV[2])) "
                    + "  return {'ACQUIRED', ''} "
                    + "end "
                    + "if string.sub(val, 1, 2) == 'C:' then "
                    + "  return {'COMPLETED', string.sub(val, 3)} "
                    + "end "
                    + "return {'IN_PROGRESS', ''}",
            List.class);

    private static final DefaultRedisScript<Long> RENEW_SCRIPT = new DefaultRedisScript<>(
            "if redis.call('GET', KEYS[1]) == ARGV[1] then "
                    + "return redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[2])) "
                    + "else return 0 end",
            Long.class);

    private static final DefaultRedisScript<Long> COMPLETE_SCRIPT = new DefaultRedisScript<>(
            "if redis.call('GET', KEYS[1]) == ARGV[1] then "
                    + "redis.call('SET', KEYS[1], ARGV[2], 'PX', tonumber(ARGV[3])) "
                    + "return 1 "
                    + "else return 0 end",
            Long.class);

    private static final DefaultRedisScript<Long> RELEASE_SCRIPT = new DefaultRedisScript<>(
            "if redis.call('GET', KEYS[1]) == ARGV[1] then "
                    + "return redis.call('DEL', KEYS[1]) "
                    + "else return 0 end",
            Long.class);

    private final StringRedisTemplate redisTemplate;
    private final SeedRedisKeyPrefix keyPrefix;

    public SeedIdempotencyStore(StringRedisTemplate redisTemplate, SeedRedisKeyPrefix keyPrefix) {
        this.redisTemplate = Objects.requireNonNull(redisTemplate, "redisTemplate must not be null");
        this.keyPrefix = Objects.requireNonNull(keyPrefix, "keyPrefix must not be null");
    }

    /** 幂等竞争状态枚举。 */
    public enum IdempotencyStatus {
        /** 首次抢占成功，进入处理中态，调用方应执行业务并在结束时调用 {@link #complete} 或 {@link #release}。 */
        ACQUIRED,
        /** 另一并发请求正在处理中，调用方应返回 409/429 提示稍后重试。 */
        IN_PROGRESS,
        /** 历史请求已完成，调用方可直接回放 {@link IdempotencyResult#cachedPayload()}。 */
        COMPLETED
    }

    /**
     * 幂等抢占结果。
     *
     * @param status        当前幂等状态
     * @param ownerToken    仅 {@link IdempotencyStatus#ACQUIRED} 时非空，用于后续 {@link #renew}/{@link #complete}/{@link #release}
     * @param cachedPayload 仅 {@link IdempotencyStatus#COMPLETED} 时非空（原 {@code null} 载荷已归一为 {@code ""}）
     */
    public record IdempotencyResult(IdempotencyStatus status, String ownerToken, String cachedPayload) {
    }

    /**
     * 原子尝试开启幂等处理。
     *
     * @param scope          业务幂等域（严禁含 {@code :}，如 {@code "pay-order"}）
     * @param idempotencyKey 幂等键（允许含 {@code :}）
     * @param processingTtl  处理中租约时长（须在 {@code [1s, 1h]} 且大于下游调用超时上限）
     */
    public IdempotencyResult tryStart(String scope, String idempotencyKey, Duration processingTtl) {
        validateDuration("processingTtl", processingTtl, MIN_PROCESSING_TTL, MAX_PROCESSING_TTL);
        String fullKey = this.keyPrefix.key("idem", scope, idempotencyKey);
        String ownerToken = Ulid.next();

        List<?> rawResult = this.redisTemplate.execute(
                TRY_START_SCRIPT,
                Collections.singletonList(fullKey),
                PREFIX_PROCESSING + ownerToken,
                Long.toString(processingTtl.toMillis()));
        if (rawResult == null || rawResult.isEmpty()) {
            throw new IllegalStateException("Unexpected null/empty Redis Lua result for tryStart on key: " + fullKey);
        }
        String statusStr = String.valueOf(rawResult.get(0));
        return switch (statusStr) {
            case "ACQUIRED" -> new IdempotencyResult(IdempotencyStatus.ACQUIRED, ownerToken, null);
            case "COMPLETED" -> new IdempotencyResult(
                    IdempotencyStatus.COMPLETED,
                    null,
                    rawResult.size() > 1 && rawResult.get(1) != null ? String.valueOf(rawResult.get(1)) : "");
            case "IN_PROGRESS" -> new IdempotencyResult(IdempotencyStatus.IN_PROGRESS, null, null);
            default -> throw new IllegalStateException("Unexpected idempotency status from Redis Lua: " + statusStr);
        };
    }

    /**
     * 原子续租处理中状态（适配偶发耗时的外部支付/开票下游调用）。
     *
     * @return {@code true} 续租成功；{@code false} 表示 {@code processingTtl} 已过期、记录已完成/已释放或所有权已丢失，
     *         调用方应立即中止后续敏感操作并记录告警
     */
    public boolean renew(String scope, String idempotencyKey, String ownerToken, Duration processingTtl) {
        requireNonBlankToken(ownerToken);
        validateDuration("processingTtl", processingTtl, MIN_PROCESSING_TTL, MAX_PROCESSING_TTL);
        String fullKey = this.keyPrefix.key("idem", scope, idempotencyKey);
        Long renewed = this.redisTemplate.execute(
                RENEW_SCRIPT,
                Collections.singletonList(fullKey),
                PREFIX_PROCESSING + ownerToken.strip(),
                Long.toString(processingTtl.toMillis()));
        return Long.valueOf(1L).equals(renewed);
    }

    /**
     * 原子校验 {@code ownerToken} 后将幂等记录切换为已完成态并写入结果正缓存。
     *
     * @param resultPayload 可为 {@code null}（统一归一为 {@code ""}）；UTF-8 字节长度不可超过 {@value #MAX_PAYLOAD_UTF8_BYTES}
     * @param retentionTtl  结果缓存保留时长（须在 {@code [1s, 30d]}）
     * @return {@code true} 切换成功；{@code false} 表示租约已过期或状态已变更（调用方应打告警但不回滚已提交事务）
     */
    public boolean complete(String scope,
                            String idempotencyKey,
                            String ownerToken,
                            String resultPayload,
                            Duration retentionTtl) {
        requireNonBlankToken(ownerToken);
        validateDuration("retentionTtl", retentionTtl, MIN_RETENTION_TTL, MAX_RETENTION_TTL);
        String safePayload = (resultPayload == null) ? "" : resultPayload;
        int utf8Bytes = safePayload.getBytes(StandardCharsets.UTF_8).length;
        if (utf8Bytes > MAX_PAYLOAD_UTF8_BYTES) {
            throw new IllegalArgumentException(
                    "resultPayload exceeds max UTF-8 byte length (" + MAX_PAYLOAD_UTF8_BYTES + "): " + utf8Bytes);
        }
        String fullKey = this.keyPrefix.key("idem", scope, idempotencyKey);
        Long updated = this.redisTemplate.execute(
                COMPLETE_SCRIPT,
                Collections.singletonList(fullKey),
                PREFIX_PROCESSING + ownerToken.strip(),
                PREFIX_COMPLETED + safePayload,
                Long.toString(retentionTtl.toMillis()));
        return Long.valueOf(1L).equals(updated);
    }

    /**
     * 业务遇到可重试异常（非终态失败）时，原子校验 {@code ownerToken} 后删除处理中记录以允许安全重试。
     */
    public boolean release(String scope, String idempotencyKey, String ownerToken) {
        requireNonBlankToken(ownerToken);
        String fullKey = this.keyPrefix.key("idem", scope, idempotencyKey);
        Long deleted = this.redisTemplate.execute(
                RELEASE_SCRIPT,
                Collections.singletonList(fullKey),
                PREFIX_PROCESSING + ownerToken.strip());
        return Long.valueOf(1L).equals(deleted);
    }

    private static void requireNonBlankToken(String ownerToken) {
        if (ownerToken == null || ownerToken.isBlank()) {
            throw new IllegalArgumentException("ownerToken must not be blank");
        }
    }

    private static void validateDuration(String name, Duration value, Duration min, Duration max) {
        if (value == null || value.compareTo(min) < 0 || value.compareTo(max) > 0) {
            throw new IllegalArgumentException(name + " must be between " + min + " and " + max + ": " + value);
        }
    }
}
