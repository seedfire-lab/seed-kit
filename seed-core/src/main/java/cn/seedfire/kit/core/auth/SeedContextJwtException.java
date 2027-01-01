package cn.seedfire.kit.core.auth;

import java.util.Objects;

/**
 * {@code X-Seed-Context} Ed25519 JWT 签发、验签、格式或密钥解码异常。
 *
 * @since 0.5.3
 */
public class SeedContextJwtException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final Reason reason;    // 异常失败原因分类

    public SeedContextJwtException(Reason reason, String message) {
        this(reason, message, null);
    }

    public SeedContextJwtException(Reason reason, String message, Throwable cause) {
        super(message, cause);
        this.reason = Objects.requireNonNull(reason, "reason must not be null");
    }

    /** 返回结构化失败原因枚举。 */
    public Reason reason() {
        return this.reason;
    }

    /** JWT 处理失败原因枚举。 */
    public enum Reason {
        MALFORMED,                      // 格式非法、Base64URL 非法或 JSON 解析失败
        TOO_LARGE,                      // 令牌超过最大允许字节长度
        UNSUPPORTED_ALGORITHM,          // Header alg 不为 EdDSA
        UNSUPPORTED_CRITICAL_HEADER,    // Header 包含不支持的 crit 扩展声明
        MISSING_KEY_ID,                 // Header 缺少合法 kid
        INVALID_SIGNATURE,              // Ed25519 签名校验失败
        INVALID_ISSUER,                 // iss 不等于期望签发者
        INVALID_AUDIENCE,               // aud 不等于本服务 app_code
        EXPIRED,                        // 令牌已过期（超过 exp + clockSkew）
        INVALID_CLAIMS,                 // 载荷声明缺失、类型错误或不满足一致性不变量
        INVALID_KEY                     // 公钥/私钥格式或长度非法
    }
}
