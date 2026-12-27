package cn.seedfire.kit.core.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Objects;

/**
 * 敏感值包装器：避免密钥、密文或明文 Token 以裸 {@code String} 形式在领域对象中流转。
 *
 * <p>设计要点：
 * <ul>
 *   <li>{@link #toString()} 固定返回 {@code [REDACTED]}，防止 Java {@code record} 或日志框架意外泄露明文；</li>
 *   <li>{@link #equals(Object)} 采用 {@link MessageDigest#isEqual} 常量时间比对，避免敏感值比较的时序侧信道；</li>
 *   <li>有意不实现 {@link java.io.Serializable}，防止敏感凭据被意外序列化落盘或跨网络传播。</li>
 * </ul>
 */
public final class SecretValue {

    private static final String REDACTED = "[REDACTED]";    // toString() 固定脱敏占位文案

    private final String raw;                               // 封装的敏感原始字符串（允许为 null）

    public SecretValue(String raw) {
        this.raw = raw;
    }

    /** 构造一个 {@link SecretValue} 实例（允许传入 {@code null}，{@link #toString()} 依然返回 {@code [REDACTED]}）。 */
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

    /** 原始值是否为 {@code null} 或纯空白字符串。 */
    public boolean isBlank() {
        return raw == null || raw.isBlank();
    }

    /** 使用常量时间比对当前敏感值与目标字符串是否相等。 */
    public boolean constantTimeEquals(String candidate) {
        if (this.raw == null || candidate == null) {
            return this.raw == null && candidate == null;
        }
        return MessageDigest.isEqual(
                this.raw.getBytes(StandardCharsets.UTF_8),
                candidate.getBytes(StandardCharsets.UTF_8));
    }

    @Override
    public String toString() {
        return REDACTED;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        return o instanceof SecretValue other && constantTimeEquals(other.raw);
    }

    @Override
    public int hashCode() {
        return Objects.hashCode(raw);
    }
}
