package cn.seedfire.kit.core.crypto;

import java.util.regex.Pattern;

/**
 * 星火生态开放 API AK/SK 签名请求头契约（纯 JDK 不可变记录）。
 *
 * <p>下沉至 {@code seed-core}，供 Servlet 服务（{@code SeedNotify} / {@code SeedPay} / {@code SeedFin} / {@code SeedOps}）、
 * WebFlux 网关（{@code SeedGate}）以及原生宿主机哨兵（{@code seedops-host-agent}）共享同一协议头定义。
 *
 * <p>所有请求头名称均严格校验符合 RFC 7230 HTTP Header Token 字符集，防止 CR/LF 或空白引发 Header 注入。
 *
 * @param appKeyHeader    应用标识头名称（默认 {@value #DEFAULT_APP_KEY_HEADER}）
 * @param timestampHeader Unix Epoch 秒时间戳头名称（默认 {@value #DEFAULT_TIMESTAMP_HEADER}）
 * @param nonceHeader     防重放随机数头名称（默认 {@value #DEFAULT_NONCE_HEADER}）
 * @param signatureHeader HMAC-SHA256 签名头名称（默认 {@value #DEFAULT_SIGNATURE_HEADER}）
 */
public record SeedSignatureHeaders(
        String appKeyHeader,
        String timestampHeader,
        String nonceHeader,
        String signatureHeader
) {

    /** 默认应用标识头。 */
    public static final String DEFAULT_APP_KEY_HEADER = "X-Seed-App-Key";

    /** 默认时间戳头（Unix Epoch 秒）。 */
    public static final String DEFAULT_TIMESTAMP_HEADER = "X-Seed-Timestamp";

    /** 默认防重放随机数头。 */
    public static final String DEFAULT_NONCE_HEADER = "X-Seed-Nonce";

    /** 默认签名头。 */
    public static final String DEFAULT_SIGNATURE_HEADER = "X-Seed-Signature";

    private static final Pattern HEADER_TOKEN_PATTERN = Pattern.compile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$");

    /** 星火生态标准默认签名头配置。 */
    public static final SeedSignatureHeaders DEFAULTS = new SeedSignatureHeaders(
            DEFAULT_APP_KEY_HEADER,
            DEFAULT_TIMESTAMP_HEADER,
            DEFAULT_NONCE_HEADER,
            DEFAULT_SIGNATURE_HEADER
    );

    public SeedSignatureHeaders {
        appKeyHeader = requireValidHeaderName(appKeyHeader, "appKeyHeader");
        timestampHeader = requireValidHeaderName(timestampHeader, "timestampHeader");
        nonceHeader = requireValidHeaderName(nonceHeader, "nonceHeader");
        signatureHeader = requireValidHeaderName(signatureHeader, "signatureHeader");
    }

    private static String requireValidHeaderName(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        String stripped = value.strip();
        if (!HEADER_TOKEN_PATTERN.matcher(stripped).matches()) {
            throw new IllegalArgumentException(fieldName + " contains illegal HTTP header characters: " + value);
        }
        return stripped;
    }
}
