package cn.seedfire.kit.auth.internal;

import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

import cn.seedfire.kit.core.auth.Ed25519ContextJwtCodec;
import cn.seedfire.kit.core.auth.SeedContextJwtException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * {@code SeedGate} Ed25519 JWKS 公钥缓存（异步容错预热 + TTL 缓存 + 按 {@code kid} 防抖单飞刷新 + 刷新失败保留旧钥）。
 *
 * @since 0.5.3
 */
public final class JwksKeyCache {

    private static final Logger log = LoggerFactory.getLogger(JwksKeyCache.class);
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(1);    // JWKS HTTP 连接超时
    private static final Duration READ_TIMEOUT = Duration.ofSeconds(2);       // JWKS HTTP 读取超时
    private static final int DEFAULT_MAX_NEGATIVE_KID_CACHE_SIZE = 1024;      // 无效 kid 负缓存默认容量上限

    private final String jwksUri;                                             // JWKS 端点地址
    private final Duration cacheTtl;                                          // 正常缓存有效期
    private final Duration unknownKidNegativeTtl;                             // 未知无效 kid 负缓存时长与失败退避时长
    private final int maxNegativeKidCacheSize;                                // 无效 kid 负缓存最大条目数
    private final RestClient restClient;                                      // 独立 RestClient 实例
    private final JsonMapper jsonMapper;                                      // Jackson 3 解析器
    private final Clock clock;                                                // 时钟源
    private final ReentrantLock refreshLock = new ReentrantLock();            // 单飞刷新互斥锁
    private final ConcurrentHashMap<String, Instant> negativeKidCache =
            new ConcurrentHashMap<>();                                        // 无效 kid 负缓存（kid -> expiresAt）

    private volatile KeySnapshot snapshot;                                    // 当前有效公钥快照（失败保活）
    private volatile Instant nextRefreshAllowedAt = Instant.EPOCH;            // 刷新失败后的全局退避截止时间（覆盖冷启动与旧钥保活）

    public JwksKeyCache(String jwksUri,
                        Duration cacheTtl,
                        Duration unknownKidNegativeTtl,
                        JsonMapper jsonMapper,
                        Clock clock) {
        this(jwksUri, cacheTtl, unknownKidNegativeTtl, buildDefaultRestClient(), jsonMapper, clock);
    }

    public JwksKeyCache(String jwksUri,
                        Duration cacheTtl,
                        Duration unknownKidNegativeTtl,
                        RestClient restClient,
                        JsonMapper jsonMapper,
                        Clock clock) {
        this(jwksUri, cacheTtl, unknownKidNegativeTtl, DEFAULT_MAX_NEGATIVE_KID_CACHE_SIZE,
                restClient, jsonMapper, clock);
    }

    public JwksKeyCache(String jwksUri,
                        Duration cacheTtl,
                        Duration unknownKidNegativeTtl,
                        int maxNegativeKidCacheSize,
                        RestClient restClient,
                        JsonMapper jsonMapper,
                        Clock clock) {
        this.jwksUri = Objects.requireNonNull(jwksUri, "jwksUri must not be null").strip();
        this.cacheTtl = Objects.requireNonNull(cacheTtl, "cacheTtl must not be null");
        this.unknownKidNegativeTtl = Objects.requireNonNull(
                unknownKidNegativeTtl, "unknownKidNegativeTtl must not be null");
        this.maxNegativeKidCacheSize = Math.max(1, maxNegativeKidCacheSize);
        this.restClient = Objects.requireNonNull(restClient, "restClient must not be null");
        this.jsonMapper = jsonMapper == null ? JsonMapper.builder().build() : jsonMapper;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    /** 启动期异步容错预热 JWKS（失败仅打印 WARN，不阻断宿主服务启动）。 */
    public void warmupAsync() {
        Thread warmupThread = new Thread(this::safeWarmup, "seed-auth-jwks-warmup");
        warmupThread.setDaemon(true);
        warmupThread.start();
    }

    /**
     * 按 {@code kid} 解析 Ed25519 公钥：
     * <ul>
     *   <li>命中未过期快照直接返回 {@link Status#FOUND}；</li>
     *   <li>遇到新 {@code kid} 且未命中 30s 负缓存时，立即触发单飞刷新以零抖动支持密钥轮换；</li>
     *   <li>刷新后仍不存在的无效 {@code kid} 写入负缓存并返回 {@link Status#UNKNOWN_KID}；</li>
     *   <li>刷新失败时保留现有有效缓存旧钥继续服务，目标 {@code kid} 不可用时返回 {@link Status#UNAVAILABLE}。</li>
     * </ul>
     */
    public KeyResolution resolveKey(String keyId) {
        var now = this.clock.instant();
        var current = this.snapshot;

        // 1. 快速路径：未过期快照、负缓存或失败退避期内直接短路（避免冷启动或未知 kid 串行阻塞）
        var fastResult = resolveFromCacheFast(current, keyId, now);
        if (fastResult != null) {
            return fastResult;
        }

        // 2. 慢路径：单飞加锁刷新 JWKS
        this.refreshLock.lock();
        try {
            now = this.clock.instant();
            current = this.snapshot;
            fastResult = resolveFromCacheFast(current, keyId, now);
            if (fastResult != null) {
                return fastResult;
            }

            boolean refreshed = refreshInternal(now);
            current = this.snapshot;
            if (refreshed && current != null) {
                var refreshedKey = current.keys().get(keyId);
                if (refreshedKey != null) {
                    this.negativeKidCache.remove(keyId);
                    return KeyResolution.found(refreshedKey);
                }
                putNegativeKid(keyId, now);
                return KeyResolution.UNKNOWN_KID;
            }

            // 刷新失败：全局退避窗口已在 refreshInternal 中写入，旧快照仍含目标 kid 时继续保活服务
            if (current != null) {
                var staleKey = current.keys().get(keyId);
                if (staleKey != null) {
                    return KeyResolution.found(staleKey);
                }
            }
            return KeyResolution.UNAVAILABLE;
        } finally {
            this.refreshLock.unlock();
        }
    }

    private KeyResolution resolveFromCacheFast(KeySnapshot current, String keyId, Instant now) {
        boolean withinFailureBackoff = now.isBefore(this.nextRefreshAllowedAt);
        if (current == null) {
            return withinFailureBackoff ? KeyResolution.UNAVAILABLE : null;
        }

        boolean fresh = now.isBefore(current.expiresAt());
        if (fresh) {
            var cachedKey = current.keys().get(keyId);
            if (cachedKey != null) {
                return KeyResolution.found(cachedKey);
            }
            if (isNegativelyCached(keyId, now)) {
                return KeyResolution.UNKNOWN_KID;
            }
            return withinFailureBackoff ? KeyResolution.UNAVAILABLE : null;
        }

        if (withinFailureBackoff) {
            var staleKey = current.keys().get(keyId);
            return staleKey != null ? KeyResolution.found(staleKey) : KeyResolution.UNAVAILABLE;
        }
        return null;
    }

    // ---------- 内部刷新与 JWKS 解析 ----------

    private void safeWarmup() {
        this.refreshLock.lock();
        try {
            if (this.snapshot == null) {
                refreshInternal(this.clock.instant());
            }
        } finally {
            this.refreshLock.unlock();
        }
    }

    private boolean refreshInternal(Instant now) {
        try {
            String body = this.restClient.get()
                    .uri(this.jwksUri)
                    .retrieve()
                    .body(String.class);
            Map<String, PublicKey> parsedKeys = parseJwks(body);
            if (parsedKeys.isEmpty()) {
                this.nextRefreshAllowedAt = now.plus(this.unknownKidNegativeTtl);
                log.warn("[SEED_AUTH_JWKS] Fetched JWKS from {} contained no usable Ed25519 keys; keeping previous keys",
                        this.jwksUri);
                return false;
            }
            this.snapshot = new KeySnapshot(parsedKeys, now.plus(this.cacheTtl));
            this.nextRefreshAllowedAt = Instant.EPOCH;
            evictExpiredNegativeEntries(now);
            return true;
        } catch (RuntimeException ex) {
            this.nextRefreshAllowedAt = now.plus(this.unknownKidNegativeTtl);
            log.warn("[SEED_AUTH_JWKS] Failed to refresh JWKS from {} (existing keys preserved): {}",
                    this.jwksUri, ex.getMessage());
            return false;
        }
    }

    private Map<String, PublicKey> parseJwks(String rawJson) {
        if (rawJson == null || rawJson.isBlank()) {
            return Map.of();
        }
        JsonNode root = this.jsonMapper.readTree(rawJson);
        JsonNode keysNode = root.get("keys");
        if (keysNode == null || !keysNode.isArray()) {
            return Map.of();
        }

        Map<String, PublicKey> result = new LinkedHashMap<>();
        for (JsonNode jwkNode : keysNode) {
            if (!jwkNode.isObject()) {
                continue;
            }
            var kty = readText(jwkNode, "kty");
            var crv = readText(jwkNode, "crv");
            var kid = readText(jwkNode, "kid");
            var x = readText(jwkNode, "x");
            var use = readText(jwkNode, "use");
            var alg = readText(jwkNode, "alg");
            if (use != null && !"sig".equals(use)) {
                continue;
            }
            if (alg != null && !"EdDSA".equals(alg)) {
                continue;
            }
            if (!"OKP".equals(kty) || !"Ed25519".equals(crv) || kid == null || x == null) {
                continue;
            }
            try {
                PublicKey publicKey = Ed25519ContextJwtCodec.decodeEd25519Jwk(kty, crv, x);
                result.put(kid, publicKey);
            } catch (SeedContextJwtException ex) {
                log.warn("[SEED_AUTH_JWKS] Skipped invalid Ed25519 JWK entry kid={}: {}", kid, ex.getMessage());
            }
        }
        return Collections.unmodifiableMap(result);
    }

    private boolean isNegativelyCached(String keyId, Instant now) {
        Instant expiresAt = this.negativeKidCache.get(keyId);
        if (expiresAt == null) {
            return false;
        }
        if (now.isBefore(expiresAt)) {
            return true;
        }
        this.negativeKidCache.remove(keyId, expiresAt);
        return false;
    }

    private void putNegativeKid(String keyId, Instant now) {
        if (this.negativeKidCache.size() >= this.maxNegativeKidCacheSize
                && !this.negativeKidCache.containsKey(keyId)) {
            evictExpiredNegativeEntries(now);
            if (this.negativeKidCache.size() >= this.maxNegativeKidCacheSize) {
                evictEarliestNegativeEntry();
            }
        }
        this.negativeKidCache.put(keyId, now.plus(this.unknownKidNegativeTtl));
    }

    private void evictEarliestNegativeEntry() {
        String oldestKey = null;
        Instant oldestExpiry = null;
        for (Map.Entry<String, Instant> entry : this.negativeKidCache.entrySet()) {
            Instant expiry = entry.getValue();
            if (oldestExpiry == null || expiry.isBefore(oldestExpiry)) {
                oldestExpiry = expiry;
                oldestKey = entry.getKey();
            }
        }
        if (oldestKey != null) {
            this.negativeKidCache.remove(oldestKey);
        }
    }

    private void evictExpiredNegativeEntries(Instant now) {
        this.negativeKidCache.entrySet().removeIf(entry -> !now.isBefore(entry.getValue()));
    }

    private static String readText(JsonNode node, String fieldName) {
        JsonNode field = node.get(fieldName);
        if (field == null || !field.isString() || field.asString().isBlank()) {
            return null;
        }
        return field.asString().strip();
    }

    private static RestClient buildDefaultRestClient() {
        var requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(CONNECT_TIMEOUT);
        requestFactory.setReadTimeout(READ_TIMEOUT);
        return RestClient.builder()
                .requestFactory(requestFactory)
                .build();
    }

    /** 公钥解析状态。 */
    public enum Status {
        FOUND,          // 成功找到可用 Ed25519 公钥
        UNKNOWN_KID,    // JWKS 正常可达但不含该 kid（含 30s 负缓存命中）
        UNAVAILABLE     // JWKS 不可达且本地无可用缓存旧钥
    }

    /** 公钥解析结果。 */
    public record KeyResolution(
            Status status,         // 解析状态
            PublicKey publicKey    // 成功时的 Ed25519 公钥（非 FOUND 为 null）
    ) {
        public static final KeyResolution UNKNOWN_KID = new KeyResolution(Status.UNKNOWN_KID, null);
        public static final KeyResolution UNAVAILABLE = new KeyResolution(Status.UNAVAILABLE, null);

        public static KeyResolution found(PublicKey publicKey) {
            return new KeyResolution(Status.FOUND, publicKey);
        }
    }

    private record KeySnapshot(
            Map<String, PublicKey> keys,    // kid -> Ed25519 公钥映射
            Instant expiresAt               // 缓存过期时间
    ) {
    }
}
