package cn.seedfire.kit.core.crypto;

/**
 * 星火生态开放 API AK/SK 签名请求头契约（纯 JDK 不可变记录）。
 *
 * <p>下沉至 {@code seed-core}，供 Servlet 服务（{@code SeedNotify} / {@code SeedPay} / {@code SeedFin} / {@code SeedOps}）、
 * WebFlux 网关（{@code SeedGate}）以及原生宿主机哨兵（{@code seedops-host-agent}）共享同一协议头定义。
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

    /** 星火生态标准默认签名头配置。 */
    public static final SeedSignatureHeaders DEFAULTS = new SeedSignatureHeaders(
            DEFAULT_APP_KEY_HEADER,
            DEFAULT_TIMESTAMP_HEADER,
            DEFAULT_NONCE_HEADER,
            DEFAULT_SIGNATURE_HEADER
    );

    public SeedSignatureHeaders {
        appKeyHeader = requireNonBlank(appKeyHeader, "appKeyHeader");
        timestampHeader = requireNonBlank(timestampHeader, "timestampHeader");
        nonceHeader = requireNonBlank(nonceHeader, "nonceHeader");
        signatureHeader = requireNonBlank(signatureHeader, "signatureHeader");
    }

    private static String requireNonBlank(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        return value.strip();
    }
}
