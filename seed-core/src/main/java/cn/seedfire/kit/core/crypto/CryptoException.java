package cn.seedfire.kit.core.crypto;

import java.util.Objects;

/**
 * 加解密与签名处理异常。
 *
 * <p>通过 {@link Reason} 枚举区分失败原因，便于业务层按需映射为自定义错误码或 HTTP 状态码，
 * 而无需将核心加密组件耦合到特定 Web 框架或业务错误体系。
 */
public class CryptoException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /** 失败原因分类。 */
    public enum Reason {
        /** 密钥环未配置（fail-closed）。 */
        NOT_CONFIGURED,
        /** 密文信封格式或长度非法。 */
        INVALID_ENVELOPE,
        /** 信封指定的密钥版本不存在。 */
        UNKNOWN_KEY_VERSION,
        /** 加密执行失败。 */
        ENCRYPTION_FAILED,
        /** 解密或完整性认证失败（含 AAD 不匹配、密文篡改）。 */
        DECRYPTION_FAILED,
        /** 请求参数或编码格式非法。 */
        INVALID_ENCODING
    }

    private final Reason reason;

    public CryptoException(Reason reason, String message) {
        this(reason, message, null);
    }

    public CryptoException(Reason reason, String message, Throwable cause) {
        super(message, cause);
        this.reason = Objects.requireNonNull(reason, "reason must not be null");
    }

    /** 获取结构化失败原因。 */
    public Reason reason() {
        return reason;
    }
}
