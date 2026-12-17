package cn.seedfire.kit.core.crypto;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import cn.seedfire.kit.core.security.SecretValue;

/**
 * 规范化 HTTP 请求签名串构造与 HMAC-SHA256 签名/验签器（无状态、线程安全）。
 *
 * <p><b>6 行规范化签名串契约</b>（UTF-8，行尾 {@code \n}，末尾无多余换行）：
 * <pre>{@code
 * {HTTP_METHOD_UPPERCASE}
 * {RAW_REQUEST_PATH}
 * {CANONICAL_QUERY_STRING}
 * {TIMESTAMP}
 * {NONCE}
 * {BODY_SHA256_LOWER_HEX}
 * }</pre>
 *
 * <p><b>Query 规范化契约</b>：原始查询串按表单语义解码（{@code +} 视为空格），随后对 Key/Value
 * 分别做 RFC 3986 百分号编码（空格编码为 {@code %20}），按 {@code (encodedKey, encodedValue)}
 * 字典序升序排列并以 {@code =} 与 {@code &} 拼接；无参数时为空串。
 *
 * <p><b>签名与验签</b>：{@code LowercaseHex(HMAC-SHA256(secretKey, canonicalRequest))}，
 * 验签采用 {@link MessageDigest#isEqual} 常量时间比对以抵御时序侧信道攻击。
 */
public class CanonicalRequestSigner {

    /** 共享无状态默认实例。 */
    public static final CanonicalRequestSigner INSTANCE = new CanonicalRequestSigner();

    /** 空请求体的 SHA-256 小写十六进制（标准空串哈希）。 */
    public static final String EMPTY_BODY_SHA256 =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /** 免缓存大文件场景下的未签名载荷声明值。 */
    public static final String UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD";

    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final HexFormat HEX = HexFormat.of();

    /** 构造 6 行规范化签名串。 */
    public String canonicalRequest(String method, String rawPath, String rawQuery,
                                   String timestamp, String nonce, String bodySha256) {
        String normalizedMethod = method == null ? "" : method.toUpperCase(Locale.ROOT);
        return normalizedMethod + '\n'
                + (rawPath == null ? "" : rawPath) + '\n'
                + canonicalQuery(rawQuery) + '\n'
                + (timestamp == null ? "" : timestamp) + '\n'
                + (nonce == null ? "" : nonce) + '\n'
                + (bodySha256 == null || bodySha256.isBlank() ? EMPTY_BODY_SHA256 : bodySha256);
    }

    /**
     * 规范化 Query 字符串。
     *
     * @throws CryptoException 查询参数包含非法百分号编码时抛出（{@link CryptoException.Reason#INVALID_ENCODING}）
     */
    public String canonicalQuery(String rawQuery) {
        if (rawQuery == null || rawQuery.isEmpty()) {
            return "";
        }
        List<String[]> pairs = new ArrayList<>();
        for (String pair : rawQuery.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int idx = pair.indexOf('=');
            String rawKey = idx < 0 ? pair : pair.substring(0, idx);
            String rawValue = idx < 0 ? "" : pair.substring(idx + 1);
            pairs.add(new String[]{rfc3986Encode(decode(rawKey)), rfc3986Encode(decode(rawValue))});
        }
        pairs.sort(Comparator.<String[], String>comparing(p -> p[0]).thenComparing(p -> p[1]));

        StringBuilder sb = new StringBuilder();
        for (String[] pair : pairs) {
            if (sb.length() > 0) {
                sb.append('&');
            }
            sb.append(pair[0]).append('=').append(pair[1]);
        }
        return sb.toString();
    }

    /** 使用 {@link SecretValue} 包装的密钥计算 HMAC-SHA256 签名（小写十六进制）。 */
    public String sign(SecretValue secretKey, String canonicalRequest) {
        Objects.requireNonNull(secretKey, "secretKey must not be null");
        return sign(secretKey.expose(), canonicalRequest);
    }

    /** 计算 HMAC-SHA256 签名（小写十六进制）。 */
    public String sign(String plainSecretKey, String canonicalRequest) {
        Objects.requireNonNull(plainSecretKey, "plainSecretKey must not be null");
        Objects.requireNonNull(canonicalRequest, "canonicalRequest must not be null");
        if (plainSecretKey.isEmpty()) {
            throw new IllegalArgumentException("plainSecretKey must not be empty");
        }
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(plainSecretKey.getBytes(StandardCharsets.UTF_8), HMAC_ALGORITHM));
            return HEX.formatHex(mac.doFinal(canonicalRequest.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException | InvalidKeyException ex) {
            throw new IllegalStateException("HMAC-SHA256 unavailable", ex);
        }
    }

    /** 使用 {@link SecretValue} 包装的密钥执行常量时间验签（十六进制大小写不敏感）。 */
    public boolean verify(SecretValue secretKey, String canonicalRequest, String providedSignature) {
        if (secretKey == null || secretKey.isEmpty()) {
            return false;
        }
        return verify(secretKey.expose(), canonicalRequest, providedSignature);
    }

    /** 常量时间验签（十六进制大小写不敏感）。 */
    public boolean verify(String plainSecretKey, String canonicalRequest, String providedSignature) {
        if (plainSecretKey == null || plainSecretKey.isEmpty()
                || canonicalRequest == null
                || providedSignature == null || providedSignature.isBlank()) {
            return false;
        }
        byte[] expected = sign(plainSecretKey, canonicalRequest).getBytes(StandardCharsets.UTF_8);
        byte[] provided = providedSignature.trim().toLowerCase(Locale.ROOT)
                .getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(expected, provided);
    }

    /** 计算字节数组的 SHA-256 小写十六进制（空或 {@code null} 返回 {@link #EMPTY_BODY_SHA256}）。 */
    public String sha256Hex(byte[] body) {
        if (body == null || body.length == 0) {
            return EMPTY_BODY_SHA256;
        }
        try {
            return HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(body));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    /** RFC 3986 非保留字符：{@code A-Za-z0-9-._~}。 */
    private static boolean isUnreserved(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                || c == '-' || c == '.' || c == '_' || c == '~';
    }

    private static String decode(String raw) {
        try {
            return URLDecoder.decode(raw, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            throw new CryptoException(
                    CryptoException.Reason.INVALID_ENCODING, "Invalid percent-encoding in query parameter", ex);
        }
    }

    private static String rfc3986Encode(String value) {
        StringBuilder sb = new StringBuilder(value.length() + 8);
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            char c = (char) (b & 0xFF);
            if (b >= 0 && isUnreserved(c)) {
                sb.append(c);
            } else {
                sb.append('%')
                        .append(Character.toUpperCase(Character.forDigit((b >> 4) & 0xF, 16)))
                        .append(Character.toUpperCase(Character.forDigit(b & 0xF, 16)));
            }
        }
        return sb.toString();
    }
}
