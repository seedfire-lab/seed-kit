package cn.seedfire.kit.core.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@link SecretValue} 单元测试。
 */
class SecretValueTest {

    @Test
    @DisplayName("toString 固定脱敏，绝不泄露明文")
    void toStringIsRedacted() {
        SecretValue secret = SecretValue.of("sk-test-only-placeholder");
        assertThat(secret.toString()).isEqualTo("[REDACTED]");
        assertThat(secret.toString()).doesNotContain("sk-test-only-placeholder");
        assertThat("cred=" + secret).isEqualTo("cred=[REDACTED]");
    }

    @Test
    @DisplayName("expose() 显式取值，ofNullable 与 isEmpty 覆盖边界场景")
    void exposeAndEmpty() {
        assertThat(SecretValue.of("abc").expose()).isEqualTo("abc");
        assertThat(SecretValue.ofNullable(null)).isNull();
        assertThat(SecretValue.ofNullable("xyz").expose()).isEqualTo("xyz");
        assertThat(SecretValue.of("").isEmpty()).isTrue();
        assertThat(SecretValue.of(null).isEmpty()).isTrue();
        assertThat(SecretValue.of("x").isEmpty()).isFalse();
    }

    @Test
    @DisplayName("equals 与 hashCode 基于原始值")
    void equality() {
        assertThat(SecretValue.of("a")).isEqualTo(SecretValue.of("a"));
        assertThat(SecretValue.of("a")).hasSameHashCodeAs(SecretValue.of("a"));
        assertThat(SecretValue.of("a")).isNotEqualTo(SecretValue.of("b"));
    }
}
