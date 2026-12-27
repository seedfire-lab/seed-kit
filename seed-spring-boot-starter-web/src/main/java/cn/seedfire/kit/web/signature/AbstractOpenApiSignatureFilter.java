package cn.seedfire.kit.web.signature;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;

import cn.seedfire.kit.core.api.ApiResponse;
import cn.seedfire.kit.core.api.CommonErrorCodes;
import cn.seedfire.kit.core.api.SeedApiException;
import cn.seedfire.kit.core.crypto.CanonicalRequestSigner;
import cn.seedfire.kit.core.crypto.CryptoException;
import cn.seedfire.kit.core.crypto.SeedSignatureHeaders;
import cn.seedfire.kit.core.crypto.SignatureValidator;
import cn.seedfire.kit.core.security.SecretValue;
import cn.seedfire.kit.core.trace.TraceIds;
import tools.jackson.databind.json.JsonMapper;

/**
 * 开放 API 入站 AK/SK 签名验证模板基类（基于 {@link OncePerRequestFilter}）。
 *
 * <p><b>注册与执行顺序契约</b>：
 * <ul>
 *   <li>强烈建议通过 {@code FilterRegistrationBean} 显式限定生效路径（如 {@code addUrlPatterns("/open/*")}）并设置
 *       {@code setOrder(DEFAULT_FILTER_ORDER)}（{@code Ordered.HIGHEST_PRECEDENCE + 20}，严格晚于 {@code TraceIdFilter} 的 {@code +10}），
 *       同时可通过构造参数传入 {@code pathPrefixes} 对容器归一化路径（逐段剥离 {@code ;matrix} 路径参数并折叠 {@code //} 与 {@code ..}）做二次兜底，
 *       <b>主防护仍须依靠 {@code FilterRegistrationBean} URL Pattern，严禁裸标 {@code @Component} 误拦全站接口</b>；</li>
 *   <li>默认取未解码的 {@code request.getRequestURI()}（可通过 {@link #resolveRawPath(HttpServletRequest)} 覆写以在反向代理前缀重写场景还原客户端外部签名路径，
 *       该钩子仅作用于签名串构造，不改变容器路由过滤范围）与 {@code request.getQueryString()}，并强制校验全量请求体 SHA-256（拒绝客户端单方面声明 {@code UNSIGNED-PAYLOAD}）；</li>
 *   <li><b>防缓存污染顺序</b>：严格在 HMAC 签名校验通过后才调用 {@link #tryAcquireNonce(String, String)} 记录防重放 Nonce；</li>
 *   <li>子类回调（{@link #resolveCredential(String)} / {@link #tryAcquireNonce(String, String)}）允许抛出 {@link SeedApiException}
 *       以精准区分 401/403/503 语义；Filter 层错误统一序列化为 UTF-8 JSON 的标准 5 字段 {@link ApiResponse}，
 *       {@code X-Trace-Id} 响应头由前置 {@code TraceIdFilter}（遵循 {@code seed.web.trace.write-response-header} 配置）统一负责写入。</li>
 * </ul>
 *
 * @param <P> 认证通过后挂载到请求上下文的主体类型
 */
public abstract class AbstractOpenApiSignatureFilter<P> extends OncePerRequestFilter {

    /** 推荐 Filter 顺序（晚于 {@code TraceIdFilter} 默认的 {@code HIGHEST_PRECEDENCE + 10}）。 */
    public static final int DEFAULT_FILTER_ORDER = Ordered.HIGHEST_PRECEDENCE + 20;

    private static final Logger log = LoggerFactory.getLogger(AbstractOpenApiSignatureFilter.class);
    private static final String DEFAULT_INTERNAL_ERROR_MESSAGE = "Internal server error";    // 500 兜底对外文案

    private final SeedSignatureHeaders headers;    // 签名协议头名称契约
    private final Duration maxClockSkew;           // 允许的最大时钟偏移窗口
    private final int maxBodyBytes;                // 有界请求体缓存上限（字节）
    private final List<String> pathPrefixes;       // 可选二次兜底拦截路径段前缀列表
    private final JsonMapper jsonMapper;           // Filter 层错误响应序列化器
    private final Clock clock;                     // UTC 时钟源

    /** 使用默认协议头、±300s 时钟偏移、10 MB Body 上限与默认 Jackson 3 / UTC 时钟构造基类。 */
    protected AbstractOpenApiSignatureFilter() {
        this(SeedSignatureHeaders.DEFAULTS,
                SignatureValidator.DEFAULT_MAX_CLOCK_SKEW,
                CachedBodyHttpServletRequest.DEFAULT_MAX_BODY_BYTES,
                Collections.emptyList(),
                null,
                null);
    }

    /**
     * 完整配置构造函数。
     *
     * @param headers      签名请求头契约（为 {@code null} 时使用 {@link SeedSignatureHeaders#DEFAULTS}）
     * @param maxClockSkew 允许的最大时钟偏移（须非负整秒；为 {@code null} 时使用 ±300s）
     * @param maxBodyBytes 有界请求体缓存上限（须 {@code >= 0}）
     * @param pathPrefixes 可选拦截路径段前缀列表（为空时由外部 {@code FilterRegistrationBean} URL Pattern 控制；
     *                     非空时仅对匹配前缀的请求执行验签，如 {@code "/open"} 匹配 {@code "/open"} 与 {@code "/open/..."}，不误匹配 {@code "/openapi"}）
     * @param jsonMapper   可选 Jackson 3 {@link JsonMapper}（为 {@code null} 时使用默认实例）
     * @param clock        可选时钟（为 {@code null} 时使用 {@link Clock#systemUTC()}）
     */
    protected AbstractOpenApiSignatureFilter(SeedSignatureHeaders headers,
                                             Duration maxClockSkew,
                                             int maxBodyBytes,
                                             Collection<String> pathPrefixes,
                                             JsonMapper jsonMapper,
                                             Clock clock) {
        this.headers = headers == null ? SeedSignatureHeaders.DEFAULTS : headers;
        this.maxClockSkew = maxClockSkew == null ? SignatureValidator.DEFAULT_MAX_CLOCK_SKEW : maxClockSkew;
        if (this.maxClockSkew.isNegative() || this.maxClockSkew.getNano() != 0) {
            throw new IllegalArgumentException(
                    "maxClockSkew must be a non-negative whole number of seconds: " + this.maxClockSkew);
        }
        if (maxBodyBytes < 0) {
            throw new IllegalArgumentException("maxBodyBytes must not be negative: " + maxBodyBytes);
        }
        this.maxBodyBytes = maxBodyBytes;
        this.pathPrefixes = normalizePrefixes(pathPrefixes);
        this.jsonMapper = jsonMapper == null ? JsonMapper.builder().build() : jsonMapper;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    /**
     * 应用凭证查找结果：包含用于验签的密钥、Nonce 防重放隔离域及业务认证主体。
     *
     * @param <P> 主体类型
     */
    public record VerifiedCredential<P>(
            SecretValue secretKey,    // 已解密的应用私钥（包装为 SecretValue 防日志泄漏）
            String nonceScope,        // Nonce 隔离命名空间（通常为 appKey 或 appId，非空白）
            P principal               // 认证通过后传给 onAuthenticated 的业务主体
    ) {
        public VerifiedCredential {
            if (secretKey == null || secretKey.isEmpty()) {
                throw new IllegalArgumentException("secretKey must not be empty");
            }
            if (nonceScope == null || nonceScope.isBlank()) {
                throw new IllegalArgumentException("nonceScope must not be blank");
            }
            nonceScope = nonceScope.strip();
            Objects.requireNonNull(principal, "principal must not be null");
        }
    }

    // ---------- 子类扩展钩子 ----------

    /**
     * 根据 {@code appKey} 查找并解密应用凭证；返回 {@link Optional#empty()} 时基类返回 401，
     * 需要返回 403（应用禁用）或 503（存储故障）时可直接抛出 {@link SeedApiException}。
     */
    protected abstract Optional<VerifiedCredential<P>> resolveCredential(String appKey);

    /**
     * 验签通过后执行原子 Nonce 防重放登记；返回 {@code true} 表示首次使用并放行，{@code false} 表示重放拒绝（401）；
     * 存储故障时可抛出 {@link SeedApiException}（如 503）或运行时异常（500）。
     */
    protected abstract boolean tryAcquireNonce(String nonceScope, String nonce);

    /** 认证与防重放全部通过后的回调，用于将 {@code principal} 挂载至请求属性或上下文。 */
    protected abstract void onAuthenticated(HttpServletRequest request, P principal);

    /**
     * 解析参与签名的原始未解码请求路径（默认返回 {@code request.getRequestURI()}）。
     *
     * <p>若部署环境存在反向代理前缀重写，子类可覆写本方法以与客户端签名路径对齐。
     */
    protected String resolveRawPath(HttpServletRequest request) {
        var uri = request.getRequestURI();
        return (uri == null || uri.isEmpty()) ? "/" : uri;
    }

    /** 解析参与签名的请求体 SHA-256 摘要（默认强制对有界缓存后的全量请求体计算 SHA-256，拒绝客户端单方面跳过 Body 验签）。 */
    protected String resolveBodySha256(CachedBodyHttpServletRequest request) {
        return CanonicalRequestSigner.INSTANCE.sha256Hex(request.rawCachedBody());
    }

    // ---------- Filter 主干流程 ----------

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        if (this.pathPrefixes.isEmpty()) {
            return false;
        }
        var rawUri = request.getRequestURI();
        if (containsEncodedTraversalOrSeparator(rawUri)) {
            return false;
        }
        var normalizedPath = normalizeContainerPath(rawUri);
        if (normalizedPath == null) {
            return true;
        }
        for (String prefix : this.pathPrefixes) {
            if ("/".equals(prefix) || normalizedPath.equals(prefix) || normalizedPath.startsWith(prefix + "/")) {
                return false;
            }
        }
        return true;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        // 1. 提取并校验必需签名请求头、时间窗口与 Nonce 格式
        var headerInput = extractAndValidateHeaders(request, response);
        if (headerInput == null) {
            return;
        }

        // 2. 加载凭证、执行 HMAC 验签、原子登记 Nonce 并触发认证回调
        var wrappedRequest = authenticateAndWrapRequest(request, response, headerInput);
        if (wrappedRequest == null) {
            return;
        }

        // 3. 放行下游链路（携带可重复读取的缓存请求体）
        filterChain.doFilter(wrappedRequest, response);
    }

    // ---------- 内部校验、验签与错误渲染 ----------

    private SignatureHeadersInput extractAndValidateHeaders(HttpServletRequest request,
                                                            HttpServletResponse response) throws IOException {
        var appKey = request.getHeader(this.headers.appKeyHeader());
        var timestamp = request.getHeader(this.headers.timestampHeader());
        var nonce = request.getHeader(this.headers.nonceHeader());
        var signature = request.getHeader(this.headers.signatureHeader());

        if (isBlank(appKey) || isBlank(timestamp) || isBlank(nonce) || isBlank(signature)) {
            writeError(request, response, 401, CommonErrorCodes.UNAUTHORIZED, "Missing required signature headers", null);
            return null;
        }

        var cleanTimestamp = timestamp.strip();
        if (!SignatureValidator.isValidTimestamp(cleanTimestamp, this.clock, this.maxClockSkew)) {
            writeError(request, response, 401, CommonErrorCodes.UNAUTHORIZED, "Invalid or expired signature timestamp", null);
            return null;
        }

        var cleanNonce = nonce.strip();
        if (!SignatureValidator.isValidNonce(cleanNonce)) {
            writeError(request, response, 401, CommonErrorCodes.UNAUTHORIZED, "Invalid signature nonce format", null);
            return null;
        }

        return new SignatureHeadersInput(appKey.strip(), cleanTimestamp, cleanNonce, signature);
    }

    private CachedBodyHttpServletRequest authenticateAndWrapRequest(HttpServletRequest request,
                                                                    HttpServletResponse response,
                                                                    SignatureHeadersInput headerInput) throws IOException {
        try {
            Optional<VerifiedCredential<P>> credentialOpt = resolveCredential(headerInput.appKey());
            if (credentialOpt == null || credentialOpt.isEmpty()) {
                writeError(request, response, 401, CommonErrorCodes.UNAUTHORIZED, "Invalid app key", null);
                return null;
            }
            var credential = credentialOpt.get();

            var wrappedRequest = new CachedBodyHttpServletRequest(request, this.maxBodyBytes);
            var bodySha256 = resolveBodySha256(wrappedRequest);
            var canonicalRequest = CanonicalRequestSigner.INSTANCE.canonicalRequest(
                    wrappedRequest.getMethod(),
                    resolveRawPath(wrappedRequest),
                    wrappedRequest.getQueryString(),
                    headerInput.timestamp(),
                    headerInput.nonce(),
                    bodySha256);

            if (!CanonicalRequestSigner.INSTANCE.verify(credential.secretKey(), canonicalRequest, headerInput.signature())) {
                writeError(request, response, 401, CommonErrorCodes.UNAUTHORIZED, "Invalid request signature", null);
                return null;
            }

            if (!tryAcquireNonce(credential.nonceScope(), headerInput.nonce())) {
                writeError(request, response, 401, CommonErrorCodes.UNAUTHORIZED, "Duplicate request nonce", null);
                return null;
            }

            onAuthenticated(wrappedRequest, credential.principal());
            return wrappedRequest;
        } catch (CachedBodyHttpServletRequest.PayloadTooLargeException ex) {
            writeError(request, response, 413, CommonErrorCodes.PAYLOAD_TOO_LARGE,
                    "Request payload exceeds maximum allowed size", null);
            return null;
        } catch (CryptoException ex) {
            writeError(request, response, 401, CommonErrorCodes.UNAUTHORIZED, "Malformed request encoding", null);
            return null;
        } catch (SeedApiException ex) {
            handleSeedApiException(request, response, ex);
            return null;
        } catch (RuntimeException ex) {
            var traceId = resolveTraceId(request);
            log.error("[OPEN_API_AUTH_UNEXPECTED] traceId={} path={}", traceId, request.getRequestURI(), ex);
            writeError(request, response, 500, CommonErrorCodes.INTERNAL_ERROR, DEFAULT_INTERNAL_ERROR_MESSAGE, null);
            return null;
        }
    }

    private void handleSeedApiException(HttpServletRequest request,
                                        HttpServletResponse response,
                                        SeedApiException ex) throws IOException {
        var traceId = resolveTraceId(request);
        if (ex.isServerError()) {
            log.error("[OPEN_API_AUTH_ERR] traceId={} status={} code={} message={}",
                    traceId, ex.httpStatus(), ex.errorCode(), ex.getMessage(), ex);
        } else {
            log.warn("[OPEN_API_AUTH_WARN] traceId={} status={} code={} message={}",
                    traceId, ex.httpStatus(), ex.errorCode(), ex.getMessage());
        }
        var message = isBlank(ex.getMessage())
                ? (ex.isServerError() ? DEFAULT_INTERNAL_ERROR_MESSAGE : ex.errorCode())
                : ex.getMessage();
        Object detail = ex.isServerError() ? null : ex.detail();
        writeError(request, response, ex.httpStatus(), ex.errorCode(), message, detail);
    }

    private void writeError(HttpServletRequest request,
                            HttpServletResponse response,
                            int httpStatus,
                            String errorCode,
                            String message,
                            Object detail) throws IOException {
        var traceId = resolveTraceId(request);
        response.setStatus(httpStatus);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        byte[] jsonBytes = this.jsonMapper.writeValueAsBytes(
                ApiResponse.error(errorCode, message, detail, traceId));
        response.getOutputStream().write(jsonBytes);
    }

    private static String resolveTraceId(HttpServletRequest request) {
        var fromMdc = TraceIds.sanitizeOrNull(MDC.get(TraceIds.MDC_TRACE_ID));
        if (fromMdc != null) {
            return fromMdc;
        }
        if (request != null) {
            Object traceAttr = request.getAttribute(TraceIds.MDC_TRACE_ID);
            if (traceAttr instanceof String attrValue) {
                return TraceIds.sanitizeOrNull(attrValue);
            }
        }
        return null;
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private static List<String> normalizePrefixes(Collection<String> prefixes) {
        if (prefixes == null || prefixes.isEmpty()) {
            return Collections.emptyList();
        }
        List<String> normalizedList = new ArrayList<>(prefixes.size());
        for (String rawPrefix : prefixes) {
            if (rawPrefix == null || rawPrefix.isBlank()) {
                throw new IllegalArgumentException("pathPrefixes must not contain null or blank entries");
            }
            var normalizedPrefix = rawPrefix.strip();
            for (int i = 0; i < normalizedPrefix.length(); i++) {
                char ch = normalizedPrefix.charAt(i);
                if (ch <= 0x1F || ch == 0x7F || ch == '*' || ch == '?' || ch == ';' || Character.isWhitespace(ch)) {
                    throw new IllegalArgumentException("pathPrefix contains illegal characters: " + rawPrefix);
                }
            }
            if (!normalizedPrefix.startsWith("/")) {
                normalizedPrefix = "/" + normalizedPrefix;
            }
            while (normalizedPrefix.length() > 1 && normalizedPrefix.endsWith("/")) {
                normalizedPrefix = normalizedPrefix.substring(0, normalizedPrefix.length() - 1);
            }
            normalizedList.add(normalizedPrefix);
        }
        return Collections.unmodifiableList(normalizedList);
    }

    private static boolean containsEncodedTraversalOrSeparator(String rawUri) {
        if (rawUri == null || rawUri.indexOf('%') < 0) {
            return false;
        }
        var lowerUri = rawUri.toLowerCase(Locale.ROOT);
        return lowerUri.contains("%2e%2e") || lowerUri.contains("%2f") || lowerUri.contains("%5c");
    }

    /**
     * 对容器原始 URI 执行段级安全归一化（剥离 {@code ;jsessionid} 等矩阵参数、合并 {@code //} 与折叠 {@code .}/{@code ..}），
     * 防止攻击者通过 {@code /open;x=1/ping} 或 {@code /api/../open/ping} 绕过 {@link #shouldNotFilter} 前缀检查。
     */
    private static String normalizeContainerPath(String rawUri) {
        if (rawUri == null || rawUri.isEmpty()) {
            return null;
        }
        Deque<String> segmentStack = new ArrayDeque<>();
        int start = 0;
        int totalLength = rawUri.length();
        while (start <= totalLength) {
            int slashIndex = rawUri.indexOf('/', start);
            int end = (slashIndex < 0) ? totalLength : slashIndex;
            if (end > start) {
                var segment = rawUri.substring(start, end);
                int semicolonIndex = segment.indexOf(';');
                if (semicolonIndex >= 0) {
                    segment = segment.substring(0, semicolonIndex);
                }
                if ("..".equals(segment)) {
                    if (!segmentStack.isEmpty()) {
                        segmentStack.removeLast();
                    }
                } else if (!segment.isEmpty() && !".".equals(segment)) {
                    segmentStack.addLast(segment);
                }
            }
            if (slashIndex < 0) {
                break;
            }
            start = slashIndex + 1;
        }
        if (segmentStack.isEmpty()) {
            return "/";
        }
        var normalizedBuilder = new StringBuilder(rawUri.length());
        for (String segment : segmentStack) {
            normalizedBuilder.append('/').append(segment);
        }
        return normalizedBuilder.toString();
    }

    private record SignatureHeadersInput(
            String appKey,       // 去空白后的应用标识
            String timestamp,    // 校验通过的 Epoch 秒时间戳
            String nonce,        // 校验通过的防重放随机数
            String signature     // 请求头携带的原始签名串
    ) {
    }
}
