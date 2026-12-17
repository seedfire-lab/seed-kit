package cn.seedfire.kit.core.security;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@link SensitiveDataSanitizer} 单元测试。
 */
class SensitiveDataSanitizerTest {

    @Test
    @DisplayName("默认脱敏器覆盖中性敏感键并安全截断至 512 字符")
    void defaultQuerySanitization() {
        SensitiveDataSanitizer sanitizer = SensitiveDataSanitizer.defaults();
        String query = "password=pw&passwd=pw2&secret=sec&token=tk&api_key=k1&apikey=k2"
                + "&authorization=Bearer+x&ak=a1&sk=s1&safe=ok";

        assertThat(sanitizer.sanitizeQuery(query)).isEqualTo(
                "password=***&passwd=***&secret=***&token=***&api_key=***&apikey=***"
                        + "&authorization=***&ak=***&sk=***&safe=ok");
        assertThat(sanitizer.sanitizeQuery(null)).isNull();
        assertThat(sanitizer.sanitizeQuery("")).isNull();

        String longQuery = "q=" + "a".repeat(600);
        assertThat(sanitizer.sanitizeQuery(longQuery)).hasSize(SensitiveDataSanitizer.DEFAULT_MAX_QUERY_LENGTH);
    }

    @Test
    @DisplayName("防绕过：Query 与 Form 键经 URL 编码或带空白仍能准确脱敏")
    void urlEncodedAndSpacedKeysAreSanitized() {
        SensitiveDataSanitizer sanitizer = SensitiveDataSanitizer.defaults();

        assertThat(sanitizer.sanitizeQuery("pass%77ord=secret1&password%20=secret2&+token+=tk&safe=ok"))
                .isEqualTo("pass%77ord=***&password%20=***&+token+=***&safe=ok");

        byte[] form = "pass%77ord=secret1&user=tom".getBytes(StandardCharsets.UTF_8);
        assertThat(sanitizer.sanitizeBodySnippet(form, "application/x-www-form-urlencoded"))
                .isEqualTo("pass%77ord=***&user=tom");

        // contentType == null 时对表单体保守兜底脱敏
        assertThat(sanitizer.sanitizeBodySnippet(form, (String) null))
                .isEqualTo("pass%77ord=***&user=tom");
    }

    @Test
    @DisplayName("支持追加业务自定义敏感键与含特殊字符（$ / \\）的掩码")
    void customKeysAndSpecialCharMask() {
        SensitiveDataSanitizer custom = SensitiveDataSanitizer.builder()
                .additionalKeys("pass", "passcode", "custom_token")
                .mask("$1\\MASKED")
                .build();

        assertThat(custom.sanitizeQuery("pass=123&custom_token=abc&safe=ok"))
                .isEqualTo("pass=$1\\MASKED&custom_token=$1\\MASKED&safe=ok");

        byte[] json = "{\"passcode\":8848,\"custom_token\":\"abc\"}".getBytes(StandardCharsets.UTF_8);
        assertThat(custom.sanitizeBodySnippet(json, "application/json"))
                .isEqualTo("{\"passcode\":\"$1\\MASKED\",\"custom_token\":\"$1\\MASKED\"}");
    }

    @Test
    @DisplayName("JSON 字符串、数值与布尔标量脱敏并按 UTF-8 字符边界安全截断至 2KB")
    void bodySanitizationWithUtf8SafeTruncation() {
        SensitiveDataSanitizer sanitizer = SensitiveDataSanitizer.defaults();

        byte[] json = "{\"user\":\"tom\",\"password\":\"p1\",\"token\":123456,\"secret\":true,\"apikey\":\"k1\"}"
                .getBytes(StandardCharsets.UTF_8);
        String jsonSnippet = sanitizer.sanitizeBodySnippet(json, "application/json");
        assertThat(jsonSnippet)
                .contains("\"user\":\"tom\"")
                .contains("\"password\":\"***\"")
                .contains("\"token\":\"***\"")
                .contains("\"secret\":\"***\"")
                .contains("\"apikey\":\"***\"")
                .doesNotContain("p1", "123456", "k1");

        byte[] chinese = ("{\"msg\":\"" + "星火工具集".repeat(300) + "\"}").getBytes(StandardCharsets.UTF_8);
        String truncated = sanitizer.sanitizeBodySnippet(chinese, "application/json");
        assertThat(truncated.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(SensitiveDataSanitizer.DEFAULT_MAX_BODY_SNIPPET_BYTES);
        assertThat(truncated).doesNotContain("\uFFFD");
    }

    @Test
    @DisplayName("安全回归：JSON 敏感值含转义引号或在截断边界缺失闭合引号时绝不泄露明文")
    void jsonEscapedQuoteAndTruncatedValueDoNotLeak() {
        SensitiveDataSanitizer sanitizer = SensitiveDataSanitizer.builder()
                .maxBodySnippetBytes(32)
                .build();

        byte[] escaped = "{\"password\":\"ab\\\"cd\"}".getBytes(StandardCharsets.UTF_8);
        String sanitizedEscaped = sanitizer.sanitizeBodySnippet(escaped, "application/json");
        assertThat(sanitizedEscaped).isEqualTo("{\"password\":\"***\"}");
        assertThat(sanitizedEscaped).doesNotContain("ab", "cd");

        byte[] truncatedMidSecret = "{\"u\":\"1\",\"password\":\"super-secret-value-123456\"}"
                .getBytes(StandardCharsets.UTF_8);
        String sanitizedTruncated = sanitizer.sanitizeBodySnippet(truncatedMidSecret, "application/json");
        assertThat(sanitizedTruncated).isEqualTo("{\"u\":\"1\",\"password\":\"***");
        assertThat(sanitizedTruncated).doesNotContain("super", "secret");
    }
}
