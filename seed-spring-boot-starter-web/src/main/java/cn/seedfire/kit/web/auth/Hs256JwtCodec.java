package cn.seedfire.kit.web.auth;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.function.Predicate;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import cn.seedfire.kit.core.api.SeedApiException;
import cn.seedfire.kit.core.auth.AuthPrincipal;
import cn.seedfire.kit.core.auth.AuthSources;
import cn.seedfire.kit.core.id.Ulid;
import cn.seedfire.kit.core.security.SecretValue;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 基于 Jackson 3 与纯 JDK {@code HmacSHA256} 的轻量无状态 HS256 JWT 编解码器。
 *
 * <p><b>安全契约</b>：
 * <ul>
 *   <li>构造时强制校验密钥长度 {@code >= 32} 字节（256-bit）并执行防御性拷贝；</li>
 *   <li>严格校验 Header 中 {@code alg == "HS256"}（杜绝 {@code alg=none} 等降级攻击）并先执行常量时间签名校验再信任载荷；</li>
 *   <li>支持可选 {@code expectedIssuer}（标准 {@code iss} 声明），防止同主域下不同服务测试环境误配同密钥引发 Token 跨系统串用；</li>
 *   <li>不内置 JVM 内存撤销表，通过可选 {@code revokedChecker} 回调解耦单机内存与集群 Redis 撤销策略；</li>
 *   <li>{@code iat}/{@code exp} 严格按 Epoch 秒精度对齐，保证签发返回的 {@link AuthPrincipal} 与验签解出的结果严格相等。</li>
 * </ul>
 */
public final class Hs256JwtCodec {

    /** 最小 HMAC-SHA256 密钥字节长度（256-bit）。 */
    public static final int MIN_SECRET_BYTES = 32;

    /** 允许验签的最大 JWT 字符串长度（8 KB，防超长恶意 Header 消耗 Base64/JSON 解析资源）。 */
    public static final int MAX_TOKEN_LENGTH = 8192;

    private static final String HMAC_ALGORITHM = "HmacSHA256";                                  // JCA HMAC 算法标识
    private static final String JWT_ALG_HS256 = "HS256";                                        // JWT 标准 alg 声明值
    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();  // 无填充 Base64URL 编码器
    private static final Base64.Decoder URL_DECODER = Base64.getUrlDecoder();                   // Base64URL 解码器

    private final byte[] secretBytes;       // HMAC-SHA256 签名密钥（防御性拷贝）
    private final String expectedIssuer;    // 可选期望签发者（iss）
    private final JsonMapper jsonMapper;    // Jackson 3 JSON 序列化器
    private final Clock clock;              // UTC 时钟源

    /** 使用原始密钥字节（{@code >= 32} 字节）与默认配置创建编解码器。 */
    public Hs256JwtCodec(byte[] secretBytes) {
        this(secretBytes, null, null, null);
    }

    /** 使用 {@link SecretValue} 包装的 UTF-8 密钥（编码后 {@code >= 32} 字节）与默认配置创建编解码器。 */
    public Hs256JwtCodec(SecretValue secret) {
        this(secret, null, null, null);
    }

    /** 使用 {@link SecretValue}、可选 {@code expectedIssuer}、自定义 {@link JsonMapper} 与 {@link Clock} 创建编解码器。 */
    public Hs256JwtCodec(SecretValue secret, String expectedIssuer, JsonMapper jsonMapper, Clock clock) {
        this(extractSecretBytes(secret), expectedIssuer, jsonMapper, clock);
    }

    /**
     * 完整构造函数。
     *
     * @param secretBytes    HMAC-SHA256 密钥字节（非空且长度 {@code >= 32} 字节，内部执行防御性拷贝）
     * @param expectedIssuer 可选签发者标识（非空白时签发写入 {@code iss}、验签强制校验匹配）
     * @param jsonMapper     可选 Jackson 3 {@link JsonMapper}（为 {@code null} 时使用默认实例）
     * @param clock          可选时钟（为 {@code null} 时使用 {@link Clock#systemUTC()}）
     */
    public Hs256JwtCodec(byte[] secretBytes, String expectedIssuer, JsonMapper jsonMapper, Clock clock) {
        if (secretBytes == null || secretBytes.length < MIN_SECRET_BYTES) {
            throw new IllegalArgumentException(
                    "JWT secretBytes must be at least " + MIN_SECRET_BYTES + " bytes (256-bit)");
        }
        this.secretBytes = secretBytes.clone();
        this.expectedIssuer = (expectedIssuer == null || expectedIssuer.isBlank()) ? null : expectedIssuer.strip();
        this.jsonMapper = jsonMapper == null ? JsonMapper.builder().build() : jsonMapper;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    /**
     * 签发结果：包含 JWT 紧凑串、回填了 {@code tokenId}/{@code issuedAt}/{@code expireAt} 的主体与秒级有效期。
     *
     * <p>{@link #toString()} 对 {@code token} 固定打码为 {@code [REDACTED]}，避免日志误打印明文令牌。
     */
    public record IssuedToken(
            String token,               // 紧凑格式 HS256 JWT 字符串
            AuthPrincipal principal,    // 已回填 jti / iat / exp 的认证主体
            long ttlSeconds             // 有效时长（秒）
    ) {
        @Override
        public String toString() {
            return "IssuedToken[token=[REDACTED], principal=" + this.principal
                    + ", ttlSeconds=" + this.ttlSeconds + "]";
        }
    }

    /**
     * 签发 HS256 JWT。
     *
     * @param principal 认证主体（非空）
     * @param ttl       有效期（须 {@code >= 1} 秒）
     * @return 签发结果（含令牌串与回填后的认证主体）
     */
    public IssuedToken issue(AuthPrincipal principal, Duration ttl) {
        Objects.requireNonNull(principal, "principal must not be null");
        Objects.requireNonNull(ttl, "ttl must not be null");
        if (ttl.isNegative() || ttl.toSeconds() < 1) {
            throw new IllegalArgumentException("ttl must be at least 1 second: " + ttl);
        }

        // 计算秒级对齐的签发/过期时间并生成全局唯一 jti
        var window = resolveTokenWindow(ttl);
        var tokenId = Ulid.next();

        // 编码 Header/Payload 并计算 HS256 签名
        var encodedHeader = encodeJsonSegment(buildHeaderClaims());
        var encodedPayload = encodeJsonSegment(buildPayloadClaims(principal, tokenId, window));
        var signingInput = encodedHeader + "." + encodedPayload;
        var encodedSignature = URL_ENCODER.encodeToString(hmacSha256(signingInput));
        var compactToken = signingInput + "." + encodedSignature;
        if (compactToken.length() > MAX_TOKEN_LENGTH) {
            throw new IllegalArgumentException(
                    "Issued JWT token exceeds maximum allowed length (" + MAX_TOKEN_LENGTH + "): " + compactToken.length());
        }

        var issuedPrincipal = new AuthPrincipal(
                principal.subjectId(),
                principal.username(),
                principal.role(),
                principal.authSource(),
                tokenId,
                window.issuedAt(),
                window.expireAt());
        return new IssuedToken(compactToken, issuedPrincipal, window.ttlSeconds());
    }

    /** 验签并解析 JWT（不做额外撤销检查）。 */
    public AuthPrincipal verify(String token) {
        return verify(token, null);
    }

    /**
     * 验签、校验有效期/签发者与可选撤销状态并还原 {@link AuthPrincipal}。
     *
     * <p><b>401 语义错误码约定</b>（均抛出 HTTP 401 {@link SeedApiException}）：
     * <ul>
     *   <li>过期令牌：{@code code = "TOKEN_EXPIRED"}；</li>
     *   <li>已撤销令牌（{@code revokedChecker} 返回 {@code true}）：{@code code = "TOKEN_REVOKED"}；</li>
     *   <li>其他非法情形（缺失、超长、格式错误、非法编码、算法不匹配、签名篡改、签发者不匹配）：{@code code = "UNAUTHORIZED"}。</li>
     * </ul>
     *
     * @param token          紧凑格式 JWT 字符串
     * @param revokedChecker 可选撤销判定回调（入参为 {@code jti}，返回 {@code true} 表示已撤销）
     * @return 解析并通过校验的认证主体
     */
    public AuthPrincipal verify(String token, Predicate<String> revokedChecker) {
        var segments = splitAndValidateSegments(token);
        try {
            // 1. 先校验算法头与 HMAC 签名，再信任任何 Payload 字段
            verifyHeaderAlgorithm(segments.headerSegment());
            verifySignature(segments);

            // 2. 解析 Payload 并校验签发者与有效期
            var payloadNode = decodeObjectNode(segments.payloadSegment(), "Invalid JWT payload");
            validateIssuer(payloadNode);
            var expireAt = extractAndValidateExpireAt(payloadNode);
            var issuedAt = parseOptionalIssuedAt(payloadNode);

            // 3. 提取核心主体声明并执行可选撤销校验
            return extractPrincipalAndCheckRevocation(payloadNode, issuedAt, expireAt, revokedChecker);
        } catch (SeedApiException ex) {
            throw ex;
        } catch (IllegalArgumentException | DateTimeException | JacksonException ex) {
            throw SeedApiException.unauthorized("Invalid JWT token");
        }
    }

    /** 判断当前有效会话是否进入滑动续期半程窗口（剩余有效期 {@code > 0} 且严格小于总 {@code ttl} 的一半）。 */
    public boolean shouldRenew(AuthPrincipal principal, Duration ttl) {
        if (principal == null || principal.expireAt() == null || ttl == null || ttl.isNegative() || ttl.toSeconds() < 1) {
            return false;
        }
        long remainingSeconds = principal.expireAt().getEpochSecond() - this.clock.instant().getEpochSecond();
        return remainingSeconds > 0 && remainingSeconds * 2 < ttl.toSeconds();
    }

    // ---------- 签发与验签内部步骤 ----------

    private TokenWindow resolveTokenWindow(Duration ttl) {
        long ttlSeconds = ttl.toSeconds();
        long issuedAtSeconds = this.clock.instant().getEpochSecond();
        try {
            long expireAtSeconds = Math.addExact(issuedAtSeconds, ttlSeconds);
            return new TokenWindow(
                    ttlSeconds,
                    issuedAtSeconds,
                    expireAtSeconds,
                    Instant.ofEpochSecond(issuedAtSeconds),
                    Instant.ofEpochSecond(expireAtSeconds));
        } catch (ArithmeticException | DateTimeException ex) {
            throw new IllegalArgumentException("ttl exceeds supported Instant range: " + ttl, ex);
        }
    }

    private Map<String, Object> buildHeaderClaims() {
        Map<String, Object> header = new LinkedHashMap<>(2);
        header.put("alg", JWT_ALG_HS256);
        header.put("typ", "JWT");
        return header;
    }

    private Map<String, Object> buildPayloadClaims(AuthPrincipal principal, String tokenId, TokenWindow window) {
        Map<String, Object> payload = new LinkedHashMap<>(8);
        payload.put("sub", principal.subjectId());
        payload.put("uname", principal.username());
        payload.put("role", principal.role());
        payload.put("src", principal.authSource());
        payload.put("jti", tokenId);
        payload.put("iat", window.issuedAtSeconds());
        payload.put("exp", window.expireAtSeconds());
        if (this.expectedIssuer != null) {
            payload.put("iss", this.expectedIssuer);
        }
        return payload;
    }

    private String encodeJsonSegment(Map<String, Object> claims) {
        return URL_ENCODER.encodeToString(this.jsonMapper.writeValueAsBytes(claims));
    }

    private static RawJwtSegments splitAndValidateSegments(String token) {
        if (token == null || token.isBlank()) {
            throw SeedApiException.unauthorized("Missing or empty JWT token");
        }
        if (token.length() > MAX_TOKEN_LENGTH) {
            throw SeedApiException.unauthorized("JWT token exceeds maximum allowed length");
        }
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty() || parts[2].isEmpty()) {
            throw SeedApiException.unauthorized("Malformed JWT token");
        }
        if (parts[0].indexOf('=') >= 0 || parts[1].indexOf('=') >= 0 || parts[2].indexOf('=') >= 0) {
            throw SeedApiException.unauthorized("Malformed JWT Base64URL encoding");
        }
        return new RawJwtSegments(parts[0], parts[1], parts[2]);
    }

    private void verifyHeaderAlgorithm(String headerSegment) {
        var headerNode = decodeObjectNode(headerSegment, "Invalid JWT header");
        var algNode = headerNode.get("alg");
        if (algNode == null || !algNode.isString() || !JWT_ALG_HS256.equals(algNode.asString())) {
            throw SeedApiException.unauthorized("Unsupported JWT algorithm");
        }
    }

    private void verifySignature(RawJwtSegments segments) {
        byte[] providedSignature = URL_DECODER.decode(segments.signatureSegment());
        byte[] expectedSignature = hmacSha256(segments.headerSegment() + "." + segments.payloadSegment());
        if (!MessageDigest.isEqual(expectedSignature, providedSignature)) {
            throw SeedApiException.unauthorized("Invalid JWT signature");
        }
    }

    private JsonNode decodeObjectNode(String encodedSegment, String invalidMessage) {
        var node = this.jsonMapper.readTree(URL_DECODER.decode(encodedSegment));
        if (!node.isObject()) {
            throw SeedApiException.unauthorized(invalidMessage);
        }
        return node;
    }

    private void validateIssuer(JsonNode payloadNode) {
        if (this.expectedIssuer == null) {
            return;
        }
        var issuerNode = payloadNode.get("iss");
        if (issuerNode == null || !issuerNode.isString() || !this.expectedIssuer.equals(issuerNode.asString())) {
            throw SeedApiException.unauthorized("Invalid JWT issuer");
        }
    }

    private Instant extractAndValidateExpireAt(JsonNode payloadNode) {
        var expNode = payloadNode.get("exp");
        if (expNode == null || !expNode.isIntegralNumber() || !expNode.canConvertToLong()) {
            throw SeedApiException.unauthorized("Missing or invalid JWT exp claim");
        }
        long expSeconds = expNode.asLong();
        long nowSeconds = this.clock.instant().getEpochSecond();
        if (expSeconds <= nowSeconds) {
            throw SeedApiException.unauthorized("TOKEN_EXPIRED", "JWT token has expired");
        }
        return Instant.ofEpochSecond(expSeconds);
    }

    private static Instant parseOptionalIssuedAt(JsonNode payloadNode) {
        var iatNode = payloadNode.get("iat");
        if (iatNode == null || iatNode.isNull()) {
            return null;
        }
        if (!iatNode.isIntegralNumber() || !iatNode.canConvertToLong()) {
            throw SeedApiException.unauthorized("Invalid JWT iat claim");
        }
        return Instant.ofEpochSecond(iatNode.asLong());
    }

    private static AuthPrincipal extractPrincipalAndCheckRevocation(JsonNode payloadNode,
                                                                    Instant issuedAt,
                                                                    Instant expireAt,
                                                                    Predicate<String> revokedChecker) {
        var subjectId = requireStringClaim(payloadNode, "sub");
        var username = requireStringClaim(payloadNode, "uname");
        var role = requireStringClaim(payloadNode, "role");
        var tokenId = requireStringClaim(payloadNode, "jti");
        var authSource = resolveOptionalAuthSource(payloadNode);

        if (revokedChecker != null && revokedChecker.test(tokenId)) {
            throw SeedApiException.unauthorized("TOKEN_REVOKED", "JWT token has been revoked");
        }
        return new AuthPrincipal(subjectId, username, role, authSource, tokenId, issuedAt, expireAt);
    }

    private static String resolveOptionalAuthSource(JsonNode payloadNode) {
        var srcNode = payloadNode.get("src");
        if (srcNode == null || srcNode.isNull()) {
            return AuthSources.LOCAL;
        }
        if (!srcNode.isString()) {
            throw SeedApiException.unauthorized("Invalid JWT src claim");
        }
        return srcNode.asString();
    }

    private byte[] hmacSha256(String signingInput) {
        try {
            var mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(this.secretBytes, HMAC_ALGORITHM));
            return mac.doFinal(signingInput.getBytes(StandardCharsets.US_ASCII));
        } catch (NoSuchAlgorithmException | InvalidKeyException ex) {
            throw new IllegalStateException("HmacSHA256 unavailable", ex);
        }
    }

    private static String requireStringClaim(JsonNode payloadNode, String claimName) {
        var claimNode = payloadNode.get(claimName);
        if (claimNode == null || !claimNode.isString() || claimNode.asString().isBlank()) {
            throw SeedApiException.unauthorized("Missing or invalid JWT claim: " + claimName);
        }
        return claimNode.asString();
    }

    private static byte[] extractSecretBytes(SecretValue secret) {
        if (secret == null || secret.isEmpty()) {
            throw new IllegalArgumentException("JWT secret must not be empty");
        }
        return secret.expose().getBytes(StandardCharsets.UTF_8);
    }

    private record TokenWindow(
            long ttlSeconds,         // 有效时长（秒）
            long issuedAtSeconds,    // 签发 Epoch 秒
            long expireAtSeconds,    // 过期 Epoch 秒
            Instant issuedAt,        // 签发时间
            Instant expireAt         // 过期时间
    ) {
    }

    private record RawJwtSegments(
            String headerSegment,       // Base64URL 编码的 Header 段
            String payloadSegment,      // Base64URL 编码的 Payload 段
            String signatureSegment     // Base64URL 编码的 Signature 段
    ) {
    }
}
