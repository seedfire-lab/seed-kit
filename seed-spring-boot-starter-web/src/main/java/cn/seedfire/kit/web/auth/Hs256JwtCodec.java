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

    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final String JWT_ALG_HS256 = "HS256";
    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder URL_DECODER = Base64.getUrlDecoder();

    private final byte[] secretBytes;
    private final String expectedIssuer;
    private final JsonMapper jsonMapper;
    private final Clock clock;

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
    public record IssuedToken(String token, AuthPrincipal principal, long ttlSeconds) {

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
     */
    public IssuedToken issue(AuthPrincipal principal, Duration ttl) {
        Objects.requireNonNull(principal, "principal must not be null");
        Objects.requireNonNull(ttl, "ttl must not be null");
        if (ttl.isNegative() || ttl.toSeconds() < 1) {
            throw new IllegalArgumentException("ttl must be at least 1 second: " + ttl);
        }

        long ttlSeconds = ttl.toSeconds();
        long issuedAtSeconds = this.clock.instant().getEpochSecond();
        long expireAtSeconds;
        Instant issuedAt;
        Instant expireAt;
        try {
            expireAtSeconds = Math.addExact(issuedAtSeconds, ttlSeconds);
            issuedAt = Instant.ofEpochSecond(issuedAtSeconds);
            expireAt = Instant.ofEpochSecond(expireAtSeconds);
        } catch (ArithmeticException | DateTimeException ex) {
            throw new IllegalArgumentException("ttl exceeds supported Instant range: " + ttl, ex);
        }
        String tokenId = Ulid.next();

        Map<String, Object> header = new LinkedHashMap<>(2);
        header.put("alg", JWT_ALG_HS256);
        header.put("typ", "JWT");

        Map<String, Object> payload = new LinkedHashMap<>(8);
        payload.put("sub", principal.subjectId());
        payload.put("uname", principal.username());
        payload.put("role", principal.role());
        payload.put("src", principal.authSource());
        payload.put("jti", tokenId);
        payload.put("iat", issuedAtSeconds);
        payload.put("exp", expireAtSeconds);
        if (this.expectedIssuer != null) {
            payload.put("iss", this.expectedIssuer);
        }

        String encodedHeader = URL_ENCODER.encodeToString(this.jsonMapper.writeValueAsBytes(header));
        String encodedPayload = URL_ENCODER.encodeToString(this.jsonMapper.writeValueAsBytes(payload));
        String signingInput = encodedHeader + "." + encodedPayload;
        String encodedSignature = URL_ENCODER.encodeToString(hmacSha256(signingInput));
        String token = signingInput + "." + encodedSignature;
        if (token.length() > MAX_TOKEN_LENGTH) {
            throw new IllegalArgumentException(
                    "Issued JWT token exceeds maximum allowed length (" + MAX_TOKEN_LENGTH + "): " + token.length());
        }

        AuthPrincipal issuedPrincipal = new AuthPrincipal(
                principal.subjectId(),
                principal.username(),
                principal.role(),
                principal.authSource(),
                tokenId,
                issuedAt,
                expireAt
        );
        return new IssuedToken(token, issuedPrincipal, ttlSeconds);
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
     * <p><b>前端迁移提示</b>：若存量前端拦截器仅按 {@code status === 401 && code === 'UNAUTHORIZED'} 触发登出跳转，
     * 迁移时请同步兼容 {@code TOKEN_EXPIRED} / {@code TOKEN_REVOKED}，或在业务认证门面层按需收敛。
     *
     * @param token          紧凑格式 JWT 字符串
     * @param revokedChecker 可选撤销判定回调（入参为 {@code jti}，返回 {@code true} 表示已撤销）
     */
    public AuthPrincipal verify(String token, Predicate<String> revokedChecker) {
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

        try {
            JsonNode headerNode = this.jsonMapper.readTree(URL_DECODER.decode(parts[0]));
            if (!headerNode.isObject()) {
                throw SeedApiException.unauthorized("Invalid JWT header");
            }
            JsonNode algNode = headerNode.get("alg");
            if (algNode == null || !algNode.isString() || !JWT_ALG_HS256.equals(algNode.asString())) {
                throw SeedApiException.unauthorized("Unsupported JWT algorithm");
            }

            byte[] providedSignature = URL_DECODER.decode(parts[2]);
            byte[] expectedSignature = hmacSha256(parts[0] + "." + parts[1]);
            if (!MessageDigest.isEqual(expectedSignature, providedSignature)) {
                throw SeedApiException.unauthorized("Invalid JWT signature");
            }

            JsonNode payloadNode = this.jsonMapper.readTree(URL_DECODER.decode(parts[1]));
            if (!payloadNode.isObject()) {
                throw SeedApiException.unauthorized("Invalid JWT payload");
            }

            if (this.expectedIssuer != null) {
                JsonNode issNode = payloadNode.get("iss");
                if (issNode == null || !issNode.isString() || !this.expectedIssuer.equals(issNode.asString())) {
                    throw SeedApiException.unauthorized("Invalid JWT issuer");
                }
            }

            JsonNode expNode = payloadNode.get("exp");
            if (expNode == null || !expNode.isIntegralNumber() || !expNode.canConvertToLong()) {
                throw SeedApiException.unauthorized("Missing or invalid JWT exp claim");
            }
            long expSeconds = expNode.asLong();
            long nowSeconds = this.clock.instant().getEpochSecond();
            if (expSeconds <= nowSeconds) {
                throw SeedApiException.unauthorized("TOKEN_EXPIRED", "JWT token has expired");
            }

            Instant issuedAt = null;
            JsonNode iatNode = payloadNode.get("iat");
            if (iatNode != null && !iatNode.isNull()) {
                if (!iatNode.isIntegralNumber() || !iatNode.canConvertToLong()) {
                    throw SeedApiException.unauthorized("Invalid JWT iat claim");
                }
                issuedAt = Instant.ofEpochSecond(iatNode.asLong());
            }

            String sub = requireStringClaim(payloadNode, "sub");
            String uname = requireStringClaim(payloadNode, "uname");
            String role = requireStringClaim(payloadNode, "role");
            String jti = requireStringClaim(payloadNode, "jti");

            String src = AuthSources.LOCAL;
            JsonNode srcNode = payloadNode.get("src");
            if (srcNode != null && !srcNode.isNull()) {
                if (!srcNode.isString()) {
                    throw SeedApiException.unauthorized("Invalid JWT src claim");
                }
                src = srcNode.asString();
            }

            if (revokedChecker != null && revokedChecker.test(jti)) {
                throw SeedApiException.unauthorized("TOKEN_REVOKED", "JWT token has been revoked");
            }

            return new AuthPrincipal(sub, uname, role, src, jti, issuedAt, Instant.ofEpochSecond(expSeconds));
        } catch (SeedApiException ex) {
            throw ex;
        } catch (IllegalArgumentException | DateTimeException | JacksonException ex) {
            throw SeedApiException.unauthorized("Invalid JWT token");
        }
    }

    /**
     * 判断当前有效会话是否进入滑动续期半程窗口（剩余有效期 {@code > 0} 且严格小于总 {@code ttl} 的一半）。
     */
    public boolean shouldRenew(AuthPrincipal principal, Duration ttl) {
        if (principal == null || principal.expireAt() == null || ttl == null || ttl.isNegative() || ttl.toSeconds() < 1) {
            return false;
        }
        long remainingSeconds = principal.expireAt().getEpochSecond() - this.clock.instant().getEpochSecond();
        return remainingSeconds > 0 && remainingSeconds * 2 < ttl.toSeconds();
    }

    private byte[] hmacSha256(String signingInput) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(this.secretBytes, HMAC_ALGORITHM));
            return mac.doFinal(signingInput.getBytes(StandardCharsets.US_ASCII));
        } catch (NoSuchAlgorithmException | InvalidKeyException ex) {
            throw new IllegalStateException("HmacSHA256 unavailable", ex);
        }
    }

    private static String requireStringClaim(JsonNode payloadNode, String claimName) {
        JsonNode node = payloadNode.get(claimName);
        if (node == null || !node.isString() || node.asString().isBlank()) {
            throw SeedApiException.unauthorized("Missing or invalid JWT claim: " + claimName);
        }
        return node.asString();
    }

    private static byte[] extractSecretBytes(SecretValue secret) {
        if (secret == null || secret.isEmpty()) {
            throw new IllegalArgumentException("JWT secret must not be empty");
        }
        return secret.expose().getBytes(StandardCharsets.UTF_8);
    }
}
