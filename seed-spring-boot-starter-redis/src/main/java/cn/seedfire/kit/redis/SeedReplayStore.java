package cn.seedfire.kit.redis;

import java.time.Clock;
import java.time.Duration;
import java.util.Objects;

import org.springframework.data.redis.core.StringRedisTemplate;

import cn.seedfire.kit.core.auth.AuthPrincipal;

/**
 * 无状态防重放 Nonce 与 JWT 撤销存储（直接衔接 {@code v0.4.0} 的 {@code AbstractOpenApiSignatureFilter} 与 {@code Hs256JwtCodec}）。
 *
 * <p><b>安全契约</b>：
 * <ul>
 *   <li><b>严格 Fail-Closed</b>：Redis 故障时原样向上透出 {@code DataAccessException}；
 *       接入 {@code AbstractOpenApiSignatureFilter.tryAcquireNonce} 或 {@code Hs256JwtCodec.verify(..., revokedChecker)} 时，
 *       建议在业务适配层捕获 {@code DataAccessException} 并转为 {@code SeedApiException(503, ...)}；</li>
 *   <li><b>Nonce TTL 红线</b>：{@link #tryAcquireNonce(String, String, Duration)} 传入的 {@code ttl} 必须严格大于
 *       {@code 2 × maxClockSkew} 并留足安全余量（默认重载 {@link #DEFAULT_NONCE_TTL} 为 11 分钟，覆盖 ±300s 窗口 + 60s 余量）；</li>
 *   <li><b>JWT 撤销防假撤销</b>：{@link #revokeToken(AuthPrincipal, Clock)} 要求 {@code tokenId} 与 {@code expireAt} 均非空
 *       （否则抛 {@link IllegalArgumentException}），且仅当剩余有效期 {@code > 0} 时才追加 5 秒缓冲写入，绝不反写已过期令牌。</li>
 * </ul>
 */
public class SeedReplayStore {

    /** 默认 Nonce 防重放 TTL（11 分钟，严格大于默认 ±300s 共 600s 时钟偏移窗口并留 60s 余量）。 */
    public static final Duration DEFAULT_NONCE_TTL = Duration.ofMinutes(11);

    /** Nonce TTL 允许下界（1 秒）。 */
    public static final Duration MIN_NONCE_TTL = Duration.ofSeconds(1);

    /** Nonce TTL 允许上界（7 天）。 */
    public static final Duration MAX_NONCE_TTL = Duration.ofDays(7);

    /** JWT 撤销记录 TTL 允许上界（30 天）。 */
    public static final Duration MAX_REVOCATION_TTL = Duration.ofDays(30);

    /** 基于 {@link AuthPrincipal#expireAt()} 计算撤销 TTL 时追加的时钟偏移安全缓冲（5 秒）。 */
    public static final Duration DEFAULT_REVOCATION_BUFFER = Duration.ofSeconds(5);

    private final StringRedisTemplate redisTemplate;
    private final SeedRedisKeyPrefix keyPrefix;

    public SeedReplayStore(StringRedisTemplate redisTemplate, SeedRedisKeyPrefix keyPrefix) {
        this.redisTemplate = Objects.requireNonNull(redisTemplate, "redisTemplate must not be null");
        this.keyPrefix = Objects.requireNonNull(keyPrefix, "keyPrefix must not be null");
    }

    /**
     * 使用默认安全 TTL（11 分钟）执行原子 Nonce 首次登记（Key：{@code <prefix>nonce:<scope>:<nonce>}）。
     *
     * @return {@code true} 表示首次出现并放行；{@code false} 表示重放拒绝
     */
    public boolean tryAcquireNonce(String scope, String nonce) {
        return tryAcquireNonce(scope, nonce, DEFAULT_NONCE_TTL);
    }

    /**
     * 执行原子 Nonce 首次登记（{@code SET NX PX}）；调用方须保证 {@code ttl > 2 × maxClockSkew}。
     *
     * @param scope Nonce 隔离域（如 {@code appKey}，严禁包含 {@code :}）
     * @param nonce 本次请求随机数
     * @param ttl   防重放保留时长（须在 {@code [1s, 7d]}）
     */
    public boolean tryAcquireNonce(String scope, String nonce, Duration ttl) {
        if (ttl == null || ttl.compareTo(MIN_NONCE_TTL) < 0 || ttl.compareTo(MAX_NONCE_TTL) > 0) {
            throw new IllegalArgumentException(
                    "nonce ttl must be between " + MIN_NONCE_TTL + " and " + MAX_NONCE_TTL + ": " + ttl);
        }
        String fullKey = this.keyPrefix.key("nonce", scope, nonce);
        Boolean acquired = this.redisTemplate.opsForValue().setIfAbsent(fullKey, "1", ttl);
        return Boolean.TRUE.equals(acquired);
    }

    /**
     * 撤销指定 JWT {@code jti}（Key：{@code <prefix>revoked:jwt:<tokenId>}）；{@code ttl <= 0} 时跳过写入。
     *
     * <p>若传入 {@code (0, 1ms)} 之间的亚毫秒正时长，将向上取整为 {@code 1ms} 以避免 Redis {@code PX 0} 报错。
     *
     * @param tokenId JWT 唯一标识 {@code jti}
     * @param ttl     保留时长（须 {@code >=} 令牌剩余有效期，正值上限 {@code 30d}）
     */
    public void revokeToken(String tokenId, Duration ttl) {
        if (ttl == null) {
            throw new IllegalArgumentException("ttl must not be null");
        }
        String fullKey = this.keyPrefix.key("revoked", "jwt", tokenId);
        if (ttl.isZero() || ttl.isNegative()) {
            return;
        }
        if (ttl.compareTo(MAX_REVOCATION_TTL) > 0) {
            throw new IllegalArgumentException(
                    "revocation ttl must not exceed " + MAX_REVOCATION_TTL + ": " + ttl);
        }
        Duration effectiveTtl = (ttl.toMillis() == 0L) ? Duration.ofMillis(1) : ttl;
        this.redisTemplate.opsForValue().set(fullKey, "1", effectiveTtl);
    }

    /** 基于默认 UTC 时钟按 {@link AuthPrincipal#expireAt()} 自动计算剩余 TTL 并撤销令牌。 */
    public void revokeToken(AuthPrincipal principal) {
        revokeToken(principal, Clock.systemUTC());
    }

    /**
     * 按 {@link AuthPrincipal#expireAt()} 自动计算剩余有效期并撤销令牌（严防算错 TTL 或反写已过期令牌）。
     *
     * @throws IllegalArgumentException {@code principal} / {@code clock} / {@code principal.tokenId()} /
     *                                  {@code principal.expireAt()} 为 {@code null}，或令牌剩余有效期超过 {@code 30d} 时抛出
     */
    public void revokeToken(AuthPrincipal principal, Clock clock) {
        if (principal == null) {
            throw new IllegalArgumentException("principal must not be null");
        }
        if (clock == null) {
            throw new IllegalArgumentException("clock must not be null");
        }
        if (principal.tokenId() == null || principal.expireAt() == null) {
            throw new IllegalArgumentException("AuthPrincipal must have non-null tokenId and expireAt to be revoked");
        }
        Duration remaining = Duration.between(clock.instant(), principal.expireAt());
        if (remaining.isZero() || remaining.isNegative()) {
            return;
        }
        if (remaining.compareTo(MAX_REVOCATION_TTL) > 0) {
            throw new IllegalArgumentException(
                    "token remaining lifetime exceeds " + MAX_REVOCATION_TTL + " revocation max: " + remaining);
        }
        Duration ttlWithBuffer = remaining.plus(DEFAULT_REVOCATION_BUFFER);
        if (ttlWithBuffer.compareTo(MAX_REVOCATION_TTL) > 0) {
            ttlWithBuffer = MAX_REVOCATION_TTL;
        }
        revokeToken(principal.tokenId(), ttlWithBuffer);
    }

    /**
     * 查询指定 JWT {@code jti} 是否已被撤销（严格 fail-closed，Redis 异常向上透出）。
     */
    public boolean isTokenRevoked(String tokenId) {
        String fullKey = this.keyPrefix.key("revoked", "jwt", tokenId);
        return Boolean.TRUE.equals(this.redisTemplate.hasKey(fullKey));
    }
}
