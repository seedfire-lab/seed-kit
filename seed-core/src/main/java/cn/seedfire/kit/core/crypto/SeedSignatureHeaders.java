package cn.seedfire.kit.core.crypto;

import java.util.regex.Pattern;

/**
 * 星火生态开放 API AK/SK 签名请求头契约（纯 JDK 不可变记录）。
 *
 * <p>下沉至 {@code seed-core}，供 Servlet 服务（{@code SeedNotify} / {@code SeedPay} / {@code SeedFin} / {@code SeedOps}）、
 * WebFlux 网关（{@code SeedGate}）以及原生宿主机哨兵（{@code seedops-host-agent}）共享同一协议头定义。
 *
 * <p>所有请求头名称均严格校验符合 RFC 7230 HTTP Header Token 字符集，防止 CR/LF 或空白引发 Header 注入。
 */
public record SeedSignatureHeaders(
        String appKeyHeader,       // 应用标识头名称（默认 X-Seed-App-Key）
        String timestampHeader,    // Unix Epoch 秒时间戳头名称（默认 X-Seed-Timestamp）
        String nonceHeader,        // 防重放随机数头名称（默认 X-Seed-Nonce）
        String signatureHeader     // HMAC-SHA256 签名头名称（默认 X-Seed-Signature）
) {

    /** 默认应用标识头。 */
    public static final String DEFAULT_APP_KEY_HEADER = "X-Seed-App-Key";

    /**
     * 内网服务间调用默认标识头。
     *
     * @since 0.5.3
     */
    public static final String DEFAULT_SERVICE_ID_HEADER = "X-Seed-Service-Id";

    /**
     * 内网服务间审计操作人透传头（位于签名串外，依赖 {@code seed-net} 内网与调用方 AK/SK 信任边界）。
     *
     * @since 0.5.3
     */
    public static final String INTERNAL_ACTOR_HEADER = "X-Seed-Internal-Actor";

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

    /**
     * 星火生态内网 {@code /inner/**} 标准默认签名头配置（与 {@code SeedAdmin} 既有头名对齐）。
     *
     * @since 0.5.3
     */
    public static final SeedSignatureHeaders INNER_DEFAULTS = new SeedSignatureHeaders(
            DEFAULT_SERVICE_ID_HEADER,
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
