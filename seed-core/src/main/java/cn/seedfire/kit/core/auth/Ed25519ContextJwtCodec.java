package cn.seedfire.kit.core.auth;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import cn.seedfire.kit.core.auth.SeedContextJwtException.Reason;

/**
 * 纯 JDK 17+ Ed25519 {@code X-Seed-Context} JWT 编解码器（零第三方依赖）。
 *
 * <p><b>安全契约</b>：
 * <ul>
 *   <li>限制令牌总长度上限（{@link #MAX_TOKEN_LENGTH} = 8192），防超长报文消耗解码与解析资源；</li>
 *   <li>严格执行「先校验 Header（{@code alg == "EdDSA"}、拒绝 {@code crit}、提取 {@code kid}）与 Ed25519 签名，
 *       验签通过后再解析 Payload JSON」顺序，零依赖解析器限制嵌套深度并拒绝重复键；</li>
 *   <li>强制校验 {@code iss == "seed-gate"}、{@code aud == expectedAudience}、{@code ptype} 为网关合法类型、
 *       {@code ANONYMOUS} 与非匿名主体字段一致性，以及 {@code exp}/{@code iat} 时钟偏移窗口；</li>
 *   <li>{@link #decodeEd25519PublicKey(String)} 强制校验 Base64URL 解码后严格为 32 字节原始公钥坐标。</li>
 * </ul>
 *
 * @since 0.5.3
 */
public final class Ed25519ContextJwtCodec {

    /** 默认 {@code X-Seed-Context} 签发者标识（可通过带 {@code expectedIssuer} 重载覆盖）。 */
    public static final String EXPECTED_ISSUER = "seed-gate";

    /** 默认验签时钟偏移容忍窗口（±10 秒）。 */
    public static final Duration DEFAULT_CLOCK_SKEW = Duration.ofSeconds(10);

    /** 允许验签的上下文 JWT 最大生命周期上限（5 分钟下游兜底，防网关误配签出长青令牌）。 */
    public static final Duration MAX_TOKEN_TTL = Duration.ofMinutes(5);

    /** 允许签发/验签的最大 JWT 字符串长度（8 KB）。 */
    public static final int MAX_TOKEN_LENGTH = 8192;

    private static final String JCA_ALGORITHM = "Ed25519";                                        // JDK 原生 Ed25519 算法名
    private static final String JWT_ALG_EDDSA = "EdDSA";                                          // JWS EdDSA 算法标识
    private static final String JWK_KTY_OKP = "OKP";                                              // JWK OKP 密钥类型
    private static final String JWK_CRV_ED25519 = "Ed25519";                                      // JWK Ed25519 曲线名
    private static final int ED25519_PUBLIC_KEY_BYTES = 32;                                       // RFC 8032 公钥原始字节长度
    private static final int ED25519_SIGNATURE_BYTES = 64;                                        // RFC 8032 签名固定字节长度
    private static final int MAX_JSON_DEPTH = 4;                                                  // 零依赖 JSON 解析最大嵌套深度
    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();    // 无填充 Base64URL 编码器
    private static final Base64.Decoder URL_DECODER = Base64.getUrlDecoder();                     // Base64URL 解码器

    /** RFC 8410 Ed25519 X.509 SubjectPublicKeyInfo ASN.1 DER 固定 12 字节头。 */
    private static final byte[] ED25519_SPKI_PREFIX = new byte[] {
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    };

    private Ed25519ContextJwtCodec() {
    }

    /**
     * 签发 {@code X-Seed-Context} Ed25519 JWT（供 {@code SeedGate} 使用）。
     *
     * @param claims     上下文标准载荷（非空）
     * @param keyId      密钥标识 {@code kid}（非空白）
     * @param privateKey Ed25519 私钥（非空）
     * @return 紧凑格式 JWS 字符串
     */
    public static String sign(SeedContextClaims claims, String keyId, PrivateKey privateKey) {
        Objects.requireNonNull(claims, "claims must not be null");
        if (keyId == null || keyId.isBlank()) {
            throw new IllegalArgumentException("keyId must not be blank");
        }
        Objects.requireNonNull(privateKey, "privateKey must not be null");

        var headerJson = buildHeaderJson(keyId.strip());
        var payloadJson = buildPayloadJson(claims);
        var encodedHeader = URL_ENCODER.encodeToString(headerJson.getBytes(StandardCharsets.UTF_8));
        var encodedPayload = URL_ENCODER.encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
        var signingInput = encodedHeader + "." + encodedPayload;

        byte[] signatureBytes = signEd25519(signingInput.getBytes(StandardCharsets.US_ASCII), privateKey);
        var compactToken = signingInput + "." + URL_ENCODER.encodeToString(signatureBytes);
        if (compactToken.length() > MAX_TOKEN_LENGTH) {
            throw new SeedContextJwtException(
                    Reason.TOO_LARGE,
                    "Issued JWT token exceeds maximum allowed length (" + MAX_TOKEN_LENGTH + "): " + compactToken.length());
        }
        return compactToken;
    }

    /**
     * 仅校验令牌长度、三段格式、{@code alg == "EdDSA"}、无 {@code crit} 扩展头并提取 Header 中的 {@code kid}（不解析载荷）。
     */
    public static String extractKeyId(String token) {
        var segments = splitAndValidateSegments(token);
        var headerMap = parseAndValidateHeader(segments.headerSegment());
        return extractRequiredKeyId(headerMap);
    }

    /**
     * 使用默认签发者（{@link #EXPECTED_ISSUER}）先验签再解析载荷并校验全部标准声明。
     */
    public static SeedContextClaims verify(
            String token,
            PublicKey publicKey,
            String expectedAudience,
            Clock clock,
            Duration clockSkew) {
        return verify(token, publicKey, EXPECTED_ISSUER, expectedAudience, clock, clockSkew);
    }

    /**
     * 先验签再解析载荷并校验 {@code iss}/{@code aud}/{@code ptype}/{@code sub}-{@code sid} 一致性/{@code exp}/{@code iat}。
     *
     * @param token            紧凑格式 JWT 字符串
     * @param publicKey        Ed25519 公钥（非空）
     * @param expectedIssuer   期望签发者（非空白，默认 {@link #EXPECTED_ISSUER}）
     * @param expectedAudience 期望受众（本服务固定 {@code app_code}，非空白）
     * @param clock            时钟源（为 {@code null} 时使用 {@link Clock#systemUTC()}）
     * @param clockSkew        允许的时钟偏移（为 {@code null} 时使用 {@link #DEFAULT_CLOCK_SKEW}，不可为负）
     * @return 通过验签与全部声明校验的 {@link SeedContextClaims}
     */
    public static SeedContextClaims verify(
            String token,
            PublicKey publicKey,
            String expectedIssuer,
            String expectedAudience,
            Clock clock,
            Duration clockSkew) {
        if (publicKey == null) {
            throw new SeedContextJwtException(Reason.INVALID_KEY, "publicKey must not be null");
        }
        if (expectedIssuer == null || expectedIssuer.isBlank()) {
            throw new IllegalArgumentException("expectedIssuer must not be blank");
        }
        if (expectedAudience == null || expectedAudience.isBlank()) {
            throw new IllegalArgumentException("expectedAudience must not be blank");
        }
        var effectiveClock = clock == null ? Clock.systemUTC() : clock;
        var effectiveSkew = clockSkew == null ? DEFAULT_CLOCK_SKEW : clockSkew;
        if (effectiveSkew.isNegative()) {
            throw new IllegalArgumentException("clockSkew must not be negative: " + effectiveSkew);
        }

        // 1. 拆分令牌并校验 Header（alg=EdDSA、无 crit、含合法 kid）
        var segments = splitAndValidateSegments(token);
        var headerMap = parseAndValidateHeader(segments.headerSegment());
        extractRequiredKeyId(headerMap);

        // 2. 先验证 Ed25519 签名，验签通过后才解析 Payload JSON
        verifyEd25519Signature(segments, publicKey);

        // 3. 解析并校验 Payload 标准声明与主体一致性
        var payloadMap = decodeJsonObject(segments.payloadSegment(), "Invalid JWT payload JSON");
        return buildAndValidateClaims(
                payloadMap, expectedIssuer.strip(), expectedAudience.strip(), effectiveClock.instant(), effectiveSkew);
    }

    /**
     * 将 JWKS 中的 OKP/Ed25519 公钥（严格 32 字节 Base64URL {@code x} 坐标）还原为 JDK {@link PublicKey}。
     */
    public static PublicKey decodeEd25519PublicKey(String base64UrlX) {
        if (base64UrlX == null || base64UrlX.isBlank()) {
            throw new SeedContextJwtException(Reason.INVALID_KEY, "Ed25519 JWK x coordinate must not be blank");
        }
        var trimmed = base64UrlX.strip();
        if (trimmed.indexOf('=') >= 0) {
            throw new SeedContextJwtException(Reason.INVALID_KEY, "Ed25519 JWK x coordinate must use unpadded Base64URL");
        }
        byte[] rawKey;
        try {
            rawKey = URL_DECODER.decode(trimmed);
        } catch (IllegalArgumentException ex) {
            throw new SeedContextJwtException(Reason.INVALID_KEY, "Malformed Base64URL in Ed25519 JWK x coordinate", ex);
        }
        if (rawKey.length != ED25519_PUBLIC_KEY_BYTES) {
            throw new SeedContextJwtException(
                    Reason.INVALID_KEY,
                    "Ed25519 public key must be exactly 32 bytes, actual: " + rawKey.length);
        }

        byte[] spkiBytes = new byte[ED25519_SPKI_PREFIX.length + ED25519_PUBLIC_KEY_BYTES];
        System.arraycopy(ED25519_SPKI_PREFIX, 0, spkiBytes, 0, ED25519_SPKI_PREFIX.length);
        System.arraycopy(rawKey, 0, spkiBytes, ED25519_SPKI_PREFIX.length, ED25519_PUBLIC_KEY_BYTES);
        try {
            var keyFactory = KeyFactory.getInstance(JCA_ALGORITHM);
            return keyFactory.generatePublic(new X509EncodedKeySpec(spkiBytes));
        } catch (GeneralSecurityException ex) {
            throw new SeedContextJwtException(Reason.INVALID_KEY, "Failed to reconstruct Ed25519 PublicKey", ex);
        }
    }

    /**
     * 校验 JWK 的 {@code kty == "OKP"} 与 {@code crv == "Ed25519"} 并解码 {@code x} 坐标为 JDK {@link PublicKey}。
     */
    public static PublicKey decodeEd25519Jwk(String kty, String crv, String base64UrlX) {
        if (!JWK_KTY_OKP.equals(kty) || !JWK_CRV_ED25519.equals(crv)) {
            throw new SeedContextJwtException(
                    Reason.INVALID_KEY,
                    "Unsupported JWK key type or curve: kty=" + kty + ", crv=" + crv);
        }
        return decodeEd25519PublicKey(base64UrlX);
    }

    /**
     * 将 JDK Ed25519 {@link PublicKey} 编码为 JWKS 使用的无填充 Base64URL {@code x} 坐标（供 {@code SeedGate} 发布 JWKS 使用）。
     */
    public static String encodeEd25519PublicKey(PublicKey publicKey) {
        if (publicKey == null) {
            throw new SeedContextJwtException(Reason.INVALID_KEY, "publicKey must not be null");
        }
        byte[] encoded = publicKey.getEncoded();
        if (encoded == null || encoded.length != ED25519_SPKI_PREFIX.length + ED25519_PUBLIC_KEY_BYTES) {
            throw new SeedContextJwtException(Reason.INVALID_KEY, "Unsupported Ed25519 PublicKey encoding");
        }
        for (int i = 0; i < ED25519_SPKI_PREFIX.length; i++) {
            if (encoded[i] != ED25519_SPKI_PREFIX[i]) {
                throw new SeedContextJwtException(Reason.INVALID_KEY, "PublicKey is not an Ed25519 X.509 SPKI key");
            }
        }
        byte[] rawKey = Arrays.copyOfRange(encoded, ED25519_SPKI_PREFIX.length, encoded.length);
        return URL_ENCODER.encodeToString(rawKey);
    }

    // ---------- Header / Signature / Claims 内部步骤 ----------

    private static RawJwtSegments splitAndValidateSegments(String token) {
        if (token == null || token.isBlank()) {
            throw new SeedContextJwtException(Reason.MALFORMED, "Missing or blank JWT token");
        }
        if (token.length() > MAX_TOKEN_LENGTH) {
            throw new SeedContextJwtException(Reason.TOO_LARGE, "JWT token exceeds maximum allowed length");
        }
        int firstDot = token.indexOf('.');
        int secondDot = firstDot < 0 ? -1 : token.indexOf('.', firstDot + 1);
        int thirdDot = secondDot < 0 ? -1 : token.indexOf('.', secondDot + 1);
        if (firstDot <= 0 || secondDot <= firstDot + 1 || secondDot >= token.length() - 1 || thirdDot >= 0) {
            throw new SeedContextJwtException(Reason.MALFORMED, "Malformed compact JWT structure");
        }
        var headerSegment = token.substring(0, firstDot);
        var payloadSegment = token.substring(firstDot + 1, secondDot);
        var signatureSegment = token.substring(secondDot + 1);
        if (headerSegment.indexOf('=') >= 0
                || payloadSegment.indexOf('=') >= 0
                || signatureSegment.indexOf('=') >= 0) {
            throw new SeedContextJwtException(Reason.MALFORMED, "Malformed unpadded Base64URL encoding");
        }
        return new RawJwtSegments(headerSegment, payloadSegment, signatureSegment);
    }

    private static Map<String, Object> parseAndValidateHeader(String headerSegment) {
        var headerMap = decodeJsonObject(headerSegment, "Invalid JWT header JSON");
        Object algValue = headerMap.get("alg");
        if (!(algValue instanceof String alg) || !JWT_ALG_EDDSA.equals(alg)) {
            throw new SeedContextJwtException(Reason.UNSUPPORTED_ALGORITHM, "Unsupported JWT algorithm: " + algValue);
        }
        if (headerMap.containsKey("crit")) {
            throw new SeedContextJwtException(
                    Reason.UNSUPPORTED_CRITICAL_HEADER,
                    "Unsupported critical JWS header parameter 'crit'");
        }
        return headerMap;
    }

    private static String extractRequiredKeyId(Map<String, Object> headerMap) {
        Object kidValue = headerMap.get("kid");
        if (!(kidValue instanceof String kid) || kid.isBlank()) {
            throw new SeedContextJwtException(Reason.MISSING_KEY_ID, "Missing or blank JWT header 'kid'");
        }
        return kid.strip();
    }

    private static byte[] signEd25519(byte[] signingInput, PrivateKey privateKey) {
        try {
            var signature = Signature.getInstance(JCA_ALGORITHM);
            signature.initSign(privateKey);
            signature.update(signingInput);
            return signature.sign();
        } catch (GeneralSecurityException ex) {
            throw new SeedContextJwtException(Reason.INVALID_KEY, "Failed to sign JWT with Ed25519 private key", ex);
        }
    }

    private static void verifyEd25519Signature(RawJwtSegments segments, PublicKey publicKey) {
        byte[] signatureBytes;
        try {
            signatureBytes = URL_DECODER.decode(segments.signatureSegment());
        } catch (IllegalArgumentException ex) {
            throw new SeedContextJwtException(Reason.MALFORMED, "Malformed Base64URL signature segment", ex);
        }
        if (signatureBytes.length != ED25519_SIGNATURE_BYTES) {
            throw new SeedContextJwtException(Reason.INVALID_SIGNATURE, "Invalid Ed25519 signature length");
        }
        byte[] signingInput = (segments.headerSegment() + "." + segments.payloadSegment())
                .getBytes(StandardCharsets.US_ASCII);
        try {
            var signature = Signature.getInstance(JCA_ALGORITHM);
            signature.initVerify(publicKey);
            signature.update(signingInput);
            if (!signature.verify(signatureBytes)) {
                throw new SeedContextJwtException(Reason.INVALID_SIGNATURE, "Invalid Ed25519 JWT signature");
            }
        } catch (SeedContextJwtException ex) {
            throw ex;
        } catch (GeneralSecurityException ex) {
            throw new SeedContextJwtException(Reason.INVALID_KEY, "Failed to verify Ed25519 JWT signature", ex);
        }
    }

    private static SeedContextClaims buildAndValidateClaims(Map<String, Object> payloadMap,
                                                            String expectedIssuer,
                                                            String expectedAudience,
                                                            Instant now,
                                                            Duration clockSkew) {
        var issuer = requireStringClaim(payloadMap, "iss", Reason.INVALID_ISSUER);
        if (!expectedIssuer.equals(issuer)) {
            throw new SeedContextJwtException(
                    Reason.INVALID_ISSUER,
                    "Unexpected JWT issuer: expected=" + expectedIssuer + ", actual=" + issuer);
        }

        var audience = requireStringClaim(payloadMap, "aud", Reason.INVALID_AUDIENCE);
        if (!expectedAudience.equals(audience)) {
            throw new SeedContextJwtException(
                    Reason.INVALID_AUDIENCE,
                    "Unexpected JWT audience: expected=" + expectedAudience + ", actual=" + audience);
        }

        var jwtId = requireStringClaim(payloadMap, "jti", Reason.INVALID_CLAIMS);
        var ptype = parsePrincipalType(requireStringClaim(payloadMap, "ptype", Reason.INVALID_CLAIMS));
        var subject = optionalStringClaim(payloadMap, "sub");
        var sessionId = optionalStringClaim(payloadMap, "sid");
        var roles = parseRolesClaim(payloadMap);
        var impersonator = optionalStringClaim(payloadMap, "impersonator");

        var issuedAt = requireEpochSecondClaim(payloadMap, "iat");
        var expiresAt = requireEpochSecondClaim(payloadMap, "exp");
        if (!expiresAt.isAfter(issuedAt)) {
            throw new SeedContextJwtException(Reason.INVALID_CLAIMS, "JWT exp must be after iat");
        }
        if (Duration.between(issuedAt, expiresAt).compareTo(MAX_TOKEN_TTL) > 0) {
            throw new SeedContextJwtException(
                    Reason.INVALID_CLAIMS,
                    "JWT lifetime exceeds maximum allowed duration (" + MAX_TOKEN_TTL + ")");
        }
        if (issuedAt.isAfter(now.plus(clockSkew))) {
            throw new SeedContextJwtException(Reason.INVALID_CLAIMS, "JWT iat is in the future beyond clock skew");
        }
        if (!now.minus(clockSkew).isBefore(expiresAt)) {
            throw new SeedContextJwtException(Reason.EXPIRED, "JWT token has expired");
        }

        try {
            return new SeedContextClaims(
                    issuer, audience, jwtId, ptype, subject, sessionId, roles, impersonator, issuedAt, expiresAt);
        } catch (IllegalArgumentException ex) {
            throw new SeedContextJwtException(Reason.INVALID_CLAIMS, ex.getMessage(), ex);
        }
    }

    private static String requireStringClaim(Map<String, Object> map, String name, Reason reason) {
        Object value = map.get(name);
        if (!(value instanceof String str) || str.isBlank()) {
            throw new SeedContextJwtException(reason, "Missing or invalid JWT claim '" + name + "'");
        }
        return str.strip();
    }

    private static String optionalStringClaim(Map<String, Object> map, String name) {
        if (!map.containsKey(name) || map.get(name) == null) {
            return null;
        }
        Object value = map.get(name);
        if (!(value instanceof String str)) {
            throw new SeedContextJwtException(Reason.INVALID_CLAIMS, "JWT claim '" + name + "' must be a string or null");
        }
        return str.isBlank() ? null : str.strip();
    }

    private static SeedPrincipalType parsePrincipalType(String rawPtype) {
        SeedPrincipalType ptype;
        try {
            ptype = SeedPrincipalType.valueOf(rawPtype);
        } catch (IllegalArgumentException ex) {
            throw new SeedContextJwtException(Reason.INVALID_CLAIMS, "Unknown JWT ptype: " + rawPtype, ex);
        }
        if (!ptype.isGatewayContextType()) {
            throw new SeedContextJwtException(Reason.INVALID_CLAIMS, "Disallowed gateway JWT ptype: " + ptype);
        }
        return ptype;
    }

    private static Set<String> parseRolesClaim(Map<String, Object> map) {
        if (!map.containsKey("roles") || map.get("roles") == null) {
            return Set.of();
        }
        Object value = map.get("roles");
        if (!(value instanceof List<?> rawList)) {
            throw new SeedContextJwtException(Reason.INVALID_CLAIMS, "JWT claim 'roles' must be a JSON array");
        }
        Set<String> roleSet = new LinkedHashSet<>(rawList.size());
        for (Object item : rawList) {
            if (!(item instanceof String role) || role.isBlank()) {
                throw new SeedContextJwtException(Reason.INVALID_CLAIMS, "JWT claim 'roles' must contain non-blank strings");
            }
            roleSet.add(role.strip());
        }
        return Set.copyOf(roleSet);
    }

    private static Instant requireEpochSecondClaim(Map<String, Object> map, String name) {
        Object value = map.get(name);
        if (!(value instanceof Long epochSeconds)) {
            throw new SeedContextJwtException(Reason.INVALID_CLAIMS, "Missing or non-integer JWT claim '" + name + "'");
        }
        try {
            return Instant.ofEpochSecond(epochSeconds);
        } catch (DateTimeException ex) {
            throw new SeedContextJwtException(Reason.INVALID_CLAIMS, "Out-of-range JWT timestamp '" + name + "'", ex);
        }
    }

    private static Map<String, Object> decodeJsonObject(String encodedSegment, String errorMessage) {
        byte[] decodedBytes;
        try {
            decodedBytes = URL_DECODER.decode(encodedSegment);
        } catch (IllegalArgumentException ex) {
            throw new SeedContextJwtException(Reason.MALFORMED, errorMessage, ex);
        }
        var json = new String(decodedBytes, StandardCharsets.UTF_8);
        return MinimalJsonParser.parseObject(json);
    }

    // ---------- 零依赖 JSON 序列化 ----------

    private static String buildHeaderJson(String keyId) {
        var jsonBuilder = new StringBuilder(64);
        jsonBuilder.append("{\"alg\":\"").append(JWT_ALG_EDDSA)
                .append("\",\"typ\":\"JWT\",\"kid\":");
        appendJsonString(jsonBuilder, keyId);
        jsonBuilder.append('}');
        return jsonBuilder.toString();
    }

    private static String buildPayloadJson(SeedContextClaims claims) {
        var jsonBuilder = new StringBuilder(256);
        jsonBuilder.append('{');
        appendField(jsonBuilder, "iss", claims.issuer(), true);
        appendField(jsonBuilder, "aud", claims.audience(), false);
        appendField(jsonBuilder, "jti", claims.jwtId(), false);
        appendField(jsonBuilder, "ptype", claims.ptype().name(), false);
        appendNullableStringField(jsonBuilder, "sub", claims.subject());
        appendNullableStringField(jsonBuilder, "sid", claims.sessionId());
        appendStringArrayField(jsonBuilder, "roles", claims.roles());
        appendNullableStringField(jsonBuilder, "impersonator", claims.impersonator());
        jsonBuilder.append(",\"iat\":").append(claims.issuedAt().getEpochSecond());
        jsonBuilder.append(",\"exp\":").append(claims.expiresAt().getEpochSecond());
        jsonBuilder.append('}');
        return jsonBuilder.toString();
    }

    private static void appendField(StringBuilder sb, String key, String value, boolean first) {
        if (!first) {
            sb.append(',');
        }
        appendJsonString(sb, key);
        sb.append(':');
        appendJsonString(sb, value);
    }

    private static void appendNullableStringField(StringBuilder sb, String key, String value) {
        sb.append(',');
        appendJsonString(sb, key);
        sb.append(':');
        if (value == null) {
            sb.append("null");
        } else {
            appendJsonString(sb, value);
        }
    }

    private static void appendStringArrayField(StringBuilder sb, String key, Set<String> values) {
        sb.append(',');
        appendJsonString(sb, key);
        sb.append(":[");
        boolean first = true;
        for (String item : values) {
            if (!first) {
                sb.append(',');
            }
            appendJsonString(sb, item);
            first = false;
        }
        sb.append(']');
    }

    private static void appendJsonString(StringBuilder sb, String value) {
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            switch (ch) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (ch < 0x20) {
                        sb.append(String.format("\\u%04x", (int) ch));
                    } else {
                        sb.append(ch);
                    }
                }
            }
        }
        sb.append('"');
    }

    // ---------- 零依赖严格 JSON 对象解析器（限制深度 + 拒绝重复键） ----------

    private static final class MinimalJsonParser {

        private final String input;    // 待解析 JSON 文本
        private int pos;               // 当前读取游标

        private MinimalJsonParser(String input) {
            this.input = input;
        }

        static Map<String, Object> parseObject(String json) {
            if (json == null || json.isBlank()) {
                throw new SeedContextJwtException(Reason.MALFORMED, "Empty JSON object");
            }
            var parser = new MinimalJsonParser(json);
            parser.skipWhitespace();
            Map<String, Object> objectMap = parser.readObject(1);
            parser.skipWhitespace();
            if (parser.pos != parser.input.length()) {
                throw new SeedContextJwtException(Reason.MALFORMED, "Trailing characters after JSON object");
            }
            return objectMap;
        }

        private Map<String, Object> readObject(int depth) {
            checkDepth(depth);
            expect('{');
            skipWhitespace();
            Map<String, Object> result = new LinkedHashMap<>();
            if (peek('}')) {
                this.pos++;
                return result;
            }
            while (true) {
                skipWhitespace();
                var key = readString();
                if (result.containsKey(key)) {
                    throw new SeedContextJwtException(Reason.MALFORMED, "Duplicate JSON key: " + key);
                }
                skipWhitespace();
                expect(':');
                skipWhitespace();
                Object value = readValue(depth + 1);
                result.put(key, value);
                skipWhitespace();
                if (peek(',')) {
                    this.pos++;
                } else if (peek('}')) {
                    this.pos++;
                    return result;
                } else {
                    throw new SeedContextJwtException(Reason.MALFORMED, "Expected ',' or '}' in JSON object");
                }
            }
        }

        private List<Object> readArray(int depth) {
            checkDepth(depth);
            expect('[');
            skipWhitespace();
            List<Object> list = new ArrayList<>();
            if (peek(']')) {
                this.pos++;
                return list;
            }
            while (true) {
                skipWhitespace();
                list.add(readValue(depth + 1));
                skipWhitespace();
                if (peek(',')) {
                    this.pos++;
                } else if (peek(']')) {
                    this.pos++;
                    return list;
                } else {
                    throw new SeedContextJwtException(Reason.MALFORMED, "Expected ',' or ']' in JSON array");
                }
            }
        }

        private Object readValue(int depth) {
            checkDepth(depth);
            if (this.pos >= this.input.length()) {
                throw new SeedContextJwtException(Reason.MALFORMED, "Unexpected end of JSON");
            }
            char ch = this.input.charAt(this.pos);
            return switch (ch) {
                case '{' -> readObject(depth);
                case '[' -> readArray(depth);
                case '"' -> readString();
                case 't' -> readLiteral("true", Boolean.TRUE);
                case 'f' -> readLiteral("false", Boolean.FALSE);
                case 'n' -> readLiteral("null", null);
                default -> {
                    if (ch == '-' || (ch >= '0' && ch <= '9')) {
                        yield readNumber();
                    }
                    throw new SeedContextJwtException(Reason.MALFORMED, "Unexpected JSON token at position " + this.pos);
                }
            };
        }

        private String readString() {
            expect('"');
            var sb = new StringBuilder();
            while (this.pos < this.input.length()) {
                char ch = this.input.charAt(this.pos++);
                if (ch == '"') {
                    return sb.toString();
                }
                if (ch < 0x20) {
                    throw new SeedContextJwtException(Reason.MALFORMED, "Unescaped control character in JSON string");
                }
                if (ch == '\\') {
                    if (this.pos >= this.input.length()) {
                        throw new SeedContextJwtException(Reason.MALFORMED, "Incomplete escape sequence in JSON string");
                    }
                    char esc = this.input.charAt(this.pos++);
                    switch (esc) {
                        case '"', '\\', '/' -> sb.append(esc);
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> sb.append(readUnicodeEscape());
                        default -> throw new SeedContextJwtException(
                                Reason.MALFORMED, "Invalid escape character in JSON string: \\" + esc);
                    }
                } else {
                    sb.append(ch);
                }
            }
            throw new SeedContextJwtException(Reason.MALFORMED, "Unterminated JSON string");
        }

        private char readUnicodeEscape() {
            if (this.pos + 4 > this.input.length()) {
                throw new SeedContextJwtException(Reason.MALFORMED, "Incomplete unicode escape in JSON string");
            }
            int codePoint = 0;
            for (int i = 0; i < 4; i++) {
                int digit = Character.digit(this.input.charAt(this.pos++), 16);
                if (digit < 0) {
                    throw new SeedContextJwtException(Reason.MALFORMED, "Invalid hex digit in unicode escape");
                }
                codePoint = (codePoint << 4) | digit;
            }
            return (char) codePoint;
        }

        private Object readNumber() {
            int start = this.pos;
            if (peek('-')) {
                this.pos++;
            }
            if (this.pos >= this.input.length()) {
                throw new SeedContextJwtException(Reason.MALFORMED, "Invalid JSON number");
            }
            char firstDigit = this.input.charAt(this.pos);
            if (firstDigit == '0') {
                this.pos++;
            } else if (firstDigit >= '1' && firstDigit <= '9') {
                while (this.pos < this.input.length() && isDigit(this.input.charAt(this.pos))) {
                    this.pos++;
                }
            } else {
                throw new SeedContextJwtException(Reason.MALFORMED, "Invalid JSON number");
            }

            boolean isDecimal = false;
            if (peek('.')) {
                isDecimal = true;
                this.pos++;
                if (this.pos >= this.input.length() || !isDigit(this.input.charAt(this.pos))) {
                    throw new SeedContextJwtException(Reason.MALFORMED, "Invalid JSON fractional number");
                }
                while (this.pos < this.input.length() && isDigit(this.input.charAt(this.pos))) {
                    this.pos++;
                }
            }
            if (peek('e') || peek('E')) {
                isDecimal = true;
                this.pos++;
                if (peek('+') || peek('-')) {
                    this.pos++;
                }
                if (this.pos >= this.input.length() || !isDigit(this.input.charAt(this.pos))) {
                    throw new SeedContextJwtException(Reason.MALFORMED, "Invalid JSON exponent");
                }
                while (this.pos < this.input.length() && isDigit(this.input.charAt(this.pos))) {
                    this.pos++;
                }
            }

            var numberText = this.input.substring(start, this.pos);
            try {
                if (isDecimal) {
                    return Double.valueOf(numberText);
                }
                return Long.valueOf(numberText);
            } catch (NumberFormatException ex) {
                throw new SeedContextJwtException(Reason.MALFORMED, "Numeric literal out of range: " + numberText, ex);
            }
        }

        private Object readLiteral(String literal, Object value) {
            if (!this.input.startsWith(literal, this.pos)) {
                throw new SeedContextJwtException(Reason.MALFORMED, "Expected JSON literal '" + literal + "'");
            }
            this.pos += literal.length();
            return value;
        }

        private void expect(char expected) {
            if (this.pos >= this.input.length() || this.input.charAt(this.pos) != expected) {
                throw new SeedContextJwtException(Reason.MALFORMED, "Expected '" + expected + "' in JSON");
            }
            this.pos++;
        }

        private boolean peek(char expected) {
            return this.pos < this.input.length() && this.input.charAt(this.pos) == expected;
        }

        private void skipWhitespace() {
            while (this.pos < this.input.length()) {
                char ch = this.input.charAt(this.pos);
                if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
                    this.pos++;
                } else {
                    break;
                }
            }
        }

        private static void checkDepth(int depth) {
            if (depth > MAX_JSON_DEPTH) {
                throw new SeedContextJwtException(Reason.MALFORMED, "JSON nesting depth exceeds limit: " + MAX_JSON_DEPTH);
            }
        }

        private static boolean isDigit(char ch) {
            return ch >= '0' && ch <= '9';
        }
    }

    private record RawJwtSegments(
            String headerSegment,       // Base64URL 编码的 Header 段
            String payloadSegment,      // Base64URL 编码的 Payload 段
            String signatureSegment     // Base64URL 编码的 Signature 段
    ) {
    }
}
