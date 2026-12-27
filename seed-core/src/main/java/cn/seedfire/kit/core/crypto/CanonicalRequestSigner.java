package cn.seedfire.kit.core.crypto;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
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
 * <p><b>Query 规范化契约</b>：原始查询串按表单语义执行<b>严格 UTF-8</b> 百分号解码（{@code +} 视为空格，
 * 非法百分号序列或非法 UTF-8 字节如 {@code %FF} 均拒绝并抛出 {@link CryptoException}），
 * 随后对 Key/Value 分别做 RFC 3986 百分号编码（空格编码为 {@code %20}），按 {@code (encodedKey, encodedValue)}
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

    private static final String HMAC_ALGORITHM = "HmacSHA256";    // HMAC 算法名称
    private static final HexFormat HEX = HexFormat.of();          // 小写十六进制格式化器

    /**
     * 构造 6 行规范化签名串。
     *
     * @param method     HTTP 请求方法（自动转为大写）
     * @param rawPath    原始未解码请求路径
     * @param rawQuery   原始查询字符串（可为 {@code null}）
     * @param timestamp  Unix Epoch 秒时间戳字符串
     * @param nonce      防重放随机数
     * @param bodySha256 请求体 SHA-256 摘要（空白时回退为 {@link #EMPTY_BODY_SHA256}）
     * @return 6 行规范化待签名字符串
     */
    public String canonicalRequest(String method, String rawPath, String rawQuery,
                                   String timestamp, String nonce, String bodySha256) {
        var normalizedMethod = method == null ? "" : method.toUpperCase(Locale.ROOT);
        var resolvedBodySha256 = (bodySha256 == null || bodySha256.isBlank()) ? EMPTY_BODY_SHA256 : bodySha256;
        return normalizedMethod + '\n'
                + (rawPath == null ? "" : rawPath) + '\n'
                + canonicalQuery(rawQuery) + '\n'
                + (timestamp == null ? "" : timestamp) + '\n'
                + (nonce == null ? "" : nonce) + '\n'
                + resolvedBodySha256;
    }

    /**
     * 规范化 Query 字符串。
     *
     * @param rawQuery 原始查询字符串（可为 {@code null} 或空串）
     * @return 规范化排序后的查询字符串
     * @throws CryptoException 查询参数包含非法百分号编码或非法 UTF-8 字节时抛出（{@link CryptoException.Reason#INVALID_ENCODING}）
     */
    public String canonicalQuery(String rawQuery) {
        if (rawQuery == null || rawQuery.isEmpty()) {
            return "";
        }

        // 解析并按 RFC 3986 重编码所有非空键值对
        List<QueryPair> encodedPairs = parseAndEncodeQueryPairs(rawQuery);
        encodedPairs.sort(Comparator.comparing(QueryPair::encodedKey).thenComparing(QueryPair::encodedValue));

        // 拼接排序后的规范化查询串
        var canonicalQueryBuilder = new StringBuilder();
        for (QueryPair pair : encodedPairs) {
            if (canonicalQueryBuilder.length() > 0) {
                canonicalQueryBuilder.append('&');
            }
            canonicalQueryBuilder.append(pair.encodedKey()).append('=').append(pair.encodedValue());
        }
        return canonicalQueryBuilder.toString();
    }

    /** 使用 {@link SecretValue} 包装的密钥计算 HMAC-SHA256 签名（小写十六进制）。 */
    public String sign(SecretValue secretKey, String canonicalRequest) {
        Objects.requireNonNull(secretKey, "secretKey must not be null");
        return sign(secretKey.expose(), canonicalRequest);
    }

    /**
     * 计算 HMAC-SHA256 签名（小写十六进制）。
     *
     * @param plainSecretKey   明文密钥（非空）
     * @param canonicalRequest 规范化签名串（非 {@code null}）
     * @return 小写十六进制 HMAC-SHA256 签名
     */
    public String sign(String plainSecretKey, String canonicalRequest) {
        Objects.requireNonNull(plainSecretKey, "plainSecretKey must not be null");
        Objects.requireNonNull(canonicalRequest, "canonicalRequest must not be null");
        if (plainSecretKey.isEmpty()) {
            throw new IllegalArgumentException("plainSecretKey must not be empty");
        }
        try {
            var mac = Mac.getInstance(HMAC_ALGORITHM);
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
        byte[] expectedBytes = sign(plainSecretKey, canonicalRequest).getBytes(StandardCharsets.UTF_8);
        byte[] providedBytes = providedSignature.strip().toLowerCase(Locale.ROOT)
                .getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(expectedBytes, providedBytes);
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

    private static List<QueryPair> parseAndEncodeQueryPairs(String rawQuery) {
        List<QueryPair> encodedPairs = new ArrayList<>();
        for (String rawPair : rawQuery.split("&")) {
            if (rawPair.isEmpty()) {
                continue;
            }
            int equalsIndex = rawPair.indexOf('=');
            var rawKey = equalsIndex < 0 ? rawPair : rawPair.substring(0, equalsIndex);
            var rawValue = equalsIndex < 0 ? "" : rawPair.substring(equalsIndex + 1);
            encodedPairs.add(new QueryPair(
                    rfc3986Encode(decodeStrictUtf8(rawKey)),
                    rfc3986Encode(decodeStrictUtf8(rawValue))));
        }
        return encodedPairs;
    }

    /** 表单语义严格 UTF-8 解码：拒绝残缺/非法百分号编码以及非法 UTF-8 字节序列（防签名碰撞）。 */
    private static String decodeStrictUtf8(String raw) {
        if (raw.indexOf('%') < 0 && raw.indexOf('+') < 0) {
            return raw;
        }

        var decodedBytes = new ByteArrayOutputStream(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char ch = raw.charAt(i);
            if (ch == '+') {
                decodedBytes.write(' ');
            } else if (ch == '%') {
                decodedBytes.write(decodePercentByte(raw, i));
                i += 2;
            } else {
                int codePoint = raw.codePointAt(i);
                byte[] utf8Bytes = new String(Character.toChars(codePoint)).getBytes(StandardCharsets.UTF_8);
                decodedBytes.write(utf8Bytes, 0, utf8Bytes.length);
                i += Character.charCount(codePoint) - 1;
            }
        }

        var utf8Decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            return utf8Decoder.decode(ByteBuffer.wrap(decodedBytes.toByteArray())).toString();
        } catch (CharacterCodingException ex) {
            throw new CryptoException(
                    CryptoException.Reason.INVALID_ENCODING, "Invalid UTF-8 byte sequence in query parameter", ex);
        }
    }

    private static int decodePercentByte(String raw, int percentIndex) {
        if (percentIndex + 2 >= raw.length()) {
            throw new CryptoException(
                    CryptoException.Reason.INVALID_ENCODING, "Incomplete percent-encoding in query parameter");
        }
        int highNibble = Character.digit(raw.charAt(percentIndex + 1), 16);
        int lowNibble = Character.digit(raw.charAt(percentIndex + 2), 16);
        if (highNibble < 0 || lowNibble < 0) {
            throw new CryptoException(
                    CryptoException.Reason.INVALID_ENCODING, "Invalid hex digit in percent-encoding");
        }
        return (highNibble << 4) | lowNibble;
    }

    private static String rfc3986Encode(String value) {
        var encodedBuilder = new StringBuilder(value.length() + 8);
        for (byte byteVal : value.getBytes(StandardCharsets.UTF_8)) {
            char ch = (char) (byteVal & 0xFF);
            if (byteVal >= 0 && isUnreserved(ch)) {
                encodedBuilder.append(ch);
            } else {
                encodedBuilder.append('%')
                        .append(Character.toUpperCase(Character.forDigit((byteVal >> 4) & 0xF, 16)))
                        .append(Character.toUpperCase(Character.forDigit(byteVal & 0xF, 16)));
            }
        }
        return encodedBuilder.toString();
    }

    /** RFC 3986 非保留字符：{@code A-Za-z0-9-._~}。 */
    private static boolean isUnreserved(char ch) {
        return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
                || ch == '-' || ch == '.' || ch == '_' || ch == '~';
    }

    private record QueryPair(
            String encodedKey,      // RFC 3986 编码后的查询键
            String encodedValue     // RFC 3986 编码后的查询值
    ) {
    }
}
