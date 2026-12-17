package cn.seedfire.kit.core.security;

import java.util.Objects;

/**
 * 敏感值包装器：避免密钥、密文或明文 Token 以裸 {@code String} 形式在领域对象中流转。
 *
 * <p>Java {@code record} 与常见日志框架会自动调用 {@link #toString()}；本类将其固定为
 * {@code [REDACTED]}，仅通过 {@link #expose()} 显式取出原始值，降低敏感凭据意外落入日志或堆栈的风险。
 */
public final class SecretValue {

    private static final String REDACTED = "[REDACTED]";

    private final String raw;

    public SecretValue(String raw) {
        this.raw = raw;
    }

    /** 构造一个 {@link SecretValue} 实例。 */
    public static SecretValue of(String raw) {
        return new SecretValue(raw);
    }

    /** 若入参为 {@code null} 返回 {@code null}，否则返回包装后的 {@link SecretValue}。 */
    public static SecretValue ofNullable(String raw) {
        return raw == null ? null : new SecretValue(raw);
    }

    /** 显式取出明文（建议仅在加解密或凭据注入的最小作用域内调用）。 */
    public String expose() {
        return raw;
    }

    /** 原始值是否为 {@code null} 或空字符串。 */
    public boolean isEmpty() {
        return raw == null || raw.isEmpty();
    }

    @Override
    public String toString() {
        return REDACTED;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof SecretValue other && Objects.equals(this.raw, other.raw);
    }

    @Override
    public int hashCode() {
        return Objects.hashCode(raw);
    }
}
