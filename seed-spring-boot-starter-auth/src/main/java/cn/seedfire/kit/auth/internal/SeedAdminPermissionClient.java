package cn.seedfire.kit.auth.internal;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

import cn.seedfire.kit.auth.AdminPermissionProvider;
import cn.seedfire.kit.auth.AdminPermissionSnapshot;
import cn.seedfire.kit.auth.SeedAuthContext;
import cn.seedfire.kit.auth.SeedAuthException;
import cn.seedfire.kit.core.api.CommonErrorCodes;
import cn.seedfire.kit.core.auth.SeedDataScope;
import cn.seedfire.kit.core.crypto.SeedSignatureHeaders;
import cn.seedfire.kit.core.security.SecretValue;
import cn.seedfire.kit.core.trace.TraceIds;
import cn.seedfire.kit.web.signature.SeedSignatureClientHttpRequestInterceptor;
import cn.seedfire.kit.web.trace.TraceIdClientHttpRequestInterceptor;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 默认 {@link AdminPermissionProvider} 远程实现：对接 {@code SeedAdmin}
 * {@code GET /inner/admins/{adminId}/permissions?app={appCode}}。
 *
 * <p>核心保障：
 * <ul>
 *   <li>拼接 URL 前严格校验 {@code adminId} 匹配 {@code ^[A-Za-z0-9_-]{1,64}$} 防路径注入（兼容数字/雪花/ULID/UUID）；</li>
 *   <li>使用独立 {@code RestClient}，自动挂载 {@code X-Trace-Id} 透传与 {@code CanonicalRequestSigner} 内网签名
 *       （{@code SeedSignatureHeaders.INNER_DEFAULTS} + {@code X-Seed-Internal-Actor}）；</li>
 *   <li>同键并发 {@code single-flight} 合并 + 有界 TTL 缓存（5xx/超时故障绝不负缓存）；</li>
 *   <li>仅当 HTTP 200 + {@code code == "OK"} + 非空 {@code data} + {@code adminId}/{@code appCode} 回显一致时返回快照，
 *       其余所有异常一律收敛为 {@code 503 AUTH_UNAVAILABLE}。</li>
 * </ul>
 *
 * @since 0.5.3
 */
public final class SeedAdminPermissionClient implements AdminPermissionProvider {

    private static final Logger log = LoggerFactory.getLogger(SeedAdminPermissionClient.class);
    private static final Pattern ADMIN_ID_PATTERN = Pattern.compile("^[A-Za-z0-9_-]{1,64}$");    // 防路径注入的安全管理员 ID 格式（兼容数字/ULID/UUID）
    private static final Duration MAX_CONNECT_TIMEOUT = Duration.ofSeconds(1);                   // 连接超时上限（1s）
    private static final int MAX_RESPONSE_BYTES = 256 * 1024;                                    // 权限响应体最大读取上限（256 KB）

    private final String baseUrl;                                                        // SeedAdmin 内网基地址（无尾斜杠）
    private final String adminLoginUrl;                                                  // 401 登录跳转指引地址
    private final Duration cacheTtl;                                                     // 权限快照本地缓存 TTL
    private final int cacheMaxSize;                                                      // 缓存最大条目数
    private final RestClient restClient;                                                 // 独立 RestClient 实例
    private final JsonMapper jsonMapper;                                                 // Jackson 3 解析器
    private final Clock clock;                                                           // 时钟源

    private final ConcurrentHashMap<String, CacheEntry> cache = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, CompletableFuture<AdminPermissionSnapshot>> inFlight =
            new ConcurrentHashMap<>();

    public SeedAdminPermissionClient(String baseUrl,
                                     String appCode,
                                     String appKey,
                                     SecretValue secretKey,
                                     String adminLoginUrl,
                                     Duration cacheTtl,
                                     int cacheMaxSize,
                                     Duration timeout,
                                     JsonMapper jsonMapper,
                                     Clock clock) {
        this(baseUrl,
                adminLoginUrl,
                cacheTtl,
                cacheMaxSize,
                buildRestClient(appCode, appKey, secretKey, buildDefaultRequestFactory(timeout), clock),
                jsonMapper,
                clock);
    }

    public SeedAdminPermissionClient(String baseUrl,
                                     String appCode,
                                     String appKey,
                                     SecretValue secretKey,
                                     String adminLoginUrl,
                                     Duration cacheTtl,
                                     int cacheMaxSize,
                                     ClientHttpRequestFactory requestFactory,
                                     JsonMapper jsonMapper,
                                     Clock clock) {
        this(baseUrl,
                adminLoginUrl,
                cacheTtl,
                cacheMaxSize,
                buildRestClient(appCode, appKey, secretKey, requestFactory, clock),
                jsonMapper,
                clock);
    }

    public SeedAdminPermissionClient(String baseUrl,
                                     String adminLoginUrl,
                                     Duration cacheTtl,
                                     int cacheMaxSize,
                                     RestClient restClient,
                                     JsonMapper jsonMapper,
                                     Clock clock) {
        this.baseUrl = trimTrailingSlash(Objects.requireNonNull(baseUrl, "baseUrl must not be null"));
        this.adminLoginUrl = adminLoginUrl == null ? "/admin/login" : adminLoginUrl.strip();
        this.cacheTtl = Objects.requireNonNull(cacheTtl, "cacheTtl must not be null");
        this.cacheMaxSize = Math.max(1, cacheMaxSize);
        this.restClient = Objects.requireNonNull(restClient, "restClient must not be null");
        this.jsonMapper = jsonMapper == null ? JsonMapper.builder().build() : jsonMapper;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    @Override
    public AdminPermissionSnapshot load(String adminId, String sessionId, String appCode) {
        if (adminId == null || !ADMIN_ID_PATTERN.matcher(adminId.strip()).matches()) {
            throw SeedAuthException.unauthorized("ADMIN", this.adminLoginUrl, "Invalid admin identifier");
        }
        var cleanAdminId = adminId.strip();
        var cleanAppCode = Objects.requireNonNull(appCode, "appCode must not be null").strip();
        var cacheKey = buildCacheKey(cleanAdminId, sessionId, cleanAppCode);

        // 1. 命中未过期本地缓存直接返回
        var now = this.clock.instant();
        var cached = this.cache.get(cacheKey);
        if (cached != null && now.isBefore(cached.expiresAt())) {
            return cached.snapshot();
        }

        // 2. 同 key 并发 single-flight 合并，避免缓存失效瞬间击穿 SeedAdmin
        var newFuture = new CompletableFuture<AdminPermissionSnapshot>();
        var existingFuture = this.inFlight.putIfAbsent(cacheKey, newFuture);
        if (existingFuture != null) {
            return awaitInFlight(existingFuture);
        }

        try {
            var snapshot = fetchRemoteSnapshot(cleanAdminId, cleanAppCode);
            putBoundedCache(cacheKey, snapshot, this.clock.instant());
            newFuture.complete(snapshot);
            return snapshot;
        } catch (Throwable ex) {
            newFuture.completeExceptionally(ex);
            if (ex instanceof SeedAuthException authEx) {
                throw authEx;
            }
            throw SeedAuthException.authUnavailable("Failed to load admin permissions", ex);
        } finally {
            this.inFlight.remove(cacheKey, newFuture);
        }
    }

    // ---------- 远端调用、响应解析与有界缓存 ----------

    private AdminPermissionSnapshot fetchRemoteSnapshot(String adminId, String appCode) {
        var targetUrl = this.baseUrl + "/inner/admins/" + adminId + "/permissions?app=" + appCode;
        var traceId = MDC.get(TraceIds.MDC_TRACE_ID);
        try {
            return this.restClient.get()
                    .uri(targetUrl)
                    .exchange((request, response) -> handleResponse(response, adminId, appCode, traceId));
        } catch (SeedAuthException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("[SEED_AUTH_PERM_ERR] traceId={} adminId={} appCode={} failed calling SeedAdmin: {}",
                    traceId, adminId, appCode, ex.getMessage(), ex);
            throw SeedAuthException.authUnavailable("Permission service unavailable", ex);
        }
    }

    private AdminPermissionSnapshot handleResponse(ClientHttpResponse response,
                                                   String expectedAdminId,
                                                   String expectedAppCode,
                                                   String traceId) throws IOException {
        int statusCode = response.getStatusCode().value();
        if (statusCode != 200) {
            log.error("[SEED_AUTH_PERM_HTTP_ERR] traceId={} status={} adminId={} appCode={}",
                    traceId, statusCode, expectedAdminId, expectedAppCode);
            throw SeedAuthException.authUnavailable("Permission service returned HTTP " + statusCode, null);
        }

        byte[] bodyBytes = response.getBody().readNBytes(MAX_RESPONSE_BYTES + 1);
        if (bodyBytes.length > MAX_RESPONSE_BYTES) {
            log.error("[SEED_AUTH_PERM_TOO_LARGE] traceId={} adminId={} appCode={} exceeded {} bytes",
                    traceId, expectedAdminId, expectedAppCode, MAX_RESPONSE_BYTES);
            throw SeedAuthException.authUnavailable("Permission service response exceeds size limit", null);
        }
        var rawJson = new String(bodyBytes, StandardCharsets.UTF_8);
        return parseAndValidateEnvelope(rawJson, expectedAdminId, expectedAppCode, traceId);
    }

    private AdminPermissionSnapshot parseAndValidateEnvelope(String rawJson,
                                                             String expectedAdminId,
                                                             String expectedAppCode,
                                                             String traceId) {
        try {
            JsonNode root = this.jsonMapper.readTree(rawJson);
            if (!root.isObject()) {
                throw failUnavailable("Permission response is not a JSON object", traceId, expectedAdminId, expectedAppCode);
            }

            JsonNode codeNode = root.get("code");
            if (codeNode == null || !codeNode.isString() || !CommonErrorCodes.OK.equals(codeNode.asString())) {
                log.error("[SEED_AUTH_PERM_CODE_ERR] traceId={} code={} adminId={} appCode={}",
                        traceId, codeNode == null ? null : codeNode.asString(), expectedAdminId, expectedAppCode);
                throw SeedAuthException.authUnavailable("Permission service returned non-OK envelope", null);
            }

            JsonNode dataNode = root.get("data");
            if (dataNode == null || !dataNode.isObject()) {
                throw failUnavailable("Permission response missing 'data' object", traceId, expectedAdminId, expectedAppCode);
            }

            var echoedAdminId = readRequiredString(dataNode, "adminId");
            var echoedAppCode = readRequiredString(dataNode, "appCode");
            if (!expectedAdminId.equals(echoedAdminId) || !expectedAppCode.equals(echoedAppCode)) {
                log.error("[SEED_AUTH_PERM_ECHO_MISMATCH] traceId={} expectedAdminId={} actualAdminId={} "
                                + "expectedAppCode={} actualAppCode={}",
                        traceId, expectedAdminId, echoedAdminId, expectedAppCode, echoedAppCode);
                throw SeedAuthException.authUnavailable("Permission snapshot echo mismatch", null);
            }

            JsonNode authNode = dataNode.get("appAuthorized");
            if (authNode == null || !authNode.isBoolean()) {
                throw failUnavailable("Permission response missing boolean 'appAuthorized'",
                        traceId, expectedAdminId, expectedAppCode);
            }

            Set<String> roles = readStringSet(dataNode.get("roles"));
            Set<String> permissions = readStringSet(dataNode.get("permissions"));
            SeedDataScope dataScope = readDataScope(dataNode.get("dataScope"));
            return new AdminPermissionSnapshot(
                    echoedAdminId, echoedAppCode, authNode.asBoolean(), roles, permissions, dataScope);
        } catch (SeedAuthException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("[SEED_AUTH_PERM_PARSE_ERR] traceId={} adminId={} appCode={} parse failure: {}",
                    traceId, expectedAdminId, expectedAppCode, ex.getMessage(), ex);
            throw SeedAuthException.authUnavailable("Failed to parse permission response", ex);
        }
    }

    private void putBoundedCache(String cacheKey, AdminPermissionSnapshot snapshot, Instant now) {
        if (this.cache.size() >= this.cacheMaxSize && !this.cache.containsKey(cacheKey)) {
            this.cache.entrySet().removeIf(entry -> !now.isBefore(entry.getValue().expiresAt()));
            if (this.cache.size() >= this.cacheMaxSize) {
                evictEarliestExpiringEntry();
            }
        }
        this.cache.put(cacheKey, new CacheEntry(snapshot, now.plus(this.cacheTtl)));
    }

    private void evictEarliestExpiringEntry() {
        String oldestKey = null;
        Instant oldestExpiry = null;
        for (Map.Entry<String, CacheEntry> entry : this.cache.entrySet()) {
            Instant expiry = entry.getValue().expiresAt();
            if (oldestExpiry == null || expiry.isBefore(oldestExpiry)) {
                oldestExpiry = expiry;
                oldestKey = entry.getKey();
            }
        }
        if (oldestKey != null) {
            this.cache.remove(oldestKey);
        }
    }

    private static AdminPermissionSnapshot awaitInFlight(CompletableFuture<AdminPermissionSnapshot> future) {
        try {
            return future.join();
        } catch (CompletionException ex) {
            Throwable cause = ex.getCause();
            if (cause instanceof SeedAuthException authEx) {
                throw authEx;
            }
            throw SeedAuthException.authUnavailable("Failed to load admin permissions", cause);
        }
    }

    private static SeedAuthException failUnavailable(String reason, String traceId, String adminId, String appCode) {
        log.error("[SEED_AUTH_PERM_INVALID] traceId={} adminId={} appCode={} reason={}",
                traceId, adminId, appCode, reason);
        return SeedAuthException.authUnavailable("Invalid permission service response", null);
    }

    private static String readRequiredString(JsonNode node, String fieldName) {
        JsonNode field = node.get(fieldName);
        if (field == null || !field.isString() || field.asString().isBlank()) {
            throw new IllegalArgumentException("Missing string field: " + fieldName);
        }
        return field.asString().strip();
    }

    private static Set<String> readStringSet(JsonNode arrayNode) {
        if (arrayNode == null || arrayNode.isNull()) {
            return Set.of();
        }
        if (!arrayNode.isArray()) {
            throw new IllegalArgumentException("Expected JSON array");
        }
        Set<String> result = new LinkedHashSet<>();
        for (JsonNode item : arrayNode) {
            if (item != null && item.isString() && !item.asString().isBlank()) {
                result.add(item.asString().strip());
            }
        }
        return Set.copyOf(result);
    }

    private static SeedDataScope readDataScope(JsonNode scopeNode) {
        if (scopeNode == null || scopeNode.isNull()) {
            return SeedDataScope.SELF;
        }
        if (!scopeNode.isObject()) {
            throw new IllegalArgumentException("dataScope must be a JSON object");
        }
        JsonNode typeNode = scopeNode.get("scopeType");
        if (typeNode == null || !typeNode.isString() || typeNode.asString().isBlank()) {
            return SeedDataScope.SELF;
        }
        var scopeType = SeedDataScope.ScopeType.valueOf(typeNode.asString().strip());
        JsonNode deptIdsNode = scopeNode.get("deptIds");
        Set<Long> deptIds = new LinkedHashSet<>();
        if (deptIdsNode != null && deptIdsNode.isArray()) {
            for (JsonNode idNode : deptIdsNode) {
                if (idNode != null && idNode.isIntegralNumber() && idNode.canConvertToLong()) {
                    deptIds.add(idNode.asLong());
                } else if (idNode != null && idNode.isString() && !idNode.asString().isBlank()) {
                    deptIds.add(Long.parseLong(idNode.asString().strip()));
                }
            }
        }
        return new SeedDataScope(scopeType, deptIds);
    }

    private static String buildCacheKey(String adminId, String sessionId, String appCode) {
        if (sessionId != null && !sessionId.isBlank()) {
            return "sid:" + sessionId.strip() + ":" + appCode;
        }
        return "aid:" + adminId + ":" + appCode;
    }

    private static String trimTrailingSlash(String url) {
        var trimmed = url.strip();
        while (trimmed.length() > 1 && trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }

    private static ClientHttpRequestFactory buildDefaultRequestFactory(Duration timeout) {
        var effectiveTimeout = timeout == null ? Duration.ofMillis(1500) : timeout;
        var connectTimeout = effectiveTimeout.compareTo(MAX_CONNECT_TIMEOUT) < 0
                ? effectiveTimeout
                : MAX_CONNECT_TIMEOUT;

        var requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(connectTimeout);
        requestFactory.setReadTimeout(effectiveTimeout);
        return requestFactory;
    }

    private static RestClient buildRestClient(String appCode,
                                              String appKey,
                                              SecretValue secretKey,
                                              ClientHttpRequestFactory requestFactory,
                                              Clock clock) {
        var traceInterceptor = new TraceIdClientHttpRequestInterceptor();
        var signatureInterceptor = new SeedSignatureClientHttpRequestInterceptor(
                appKey,
                () -> secretKey,
                SeedSignatureHeaders.INNER_DEFAULTS,
                clock == null ? Clock.systemUTC() : clock,
                () -> SeedAuthContext.currentInternalActor(appCode));

        return RestClient.builder()
                .requestFactory(Objects.requireNonNull(requestFactory, "requestFactory must not be null"))
                .requestInterceptor(traceInterceptor)
                .requestInterceptor(signatureInterceptor)
                .build();
    }

    private record CacheEntry(
            AdminPermissionSnapshot snapshot,    // 权限快照
            Instant expiresAt                    // 本地缓存过期时间
    ) {
    }
}
