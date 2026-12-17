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
    @DisplayName("支持追加业务自定义敏感键与自定义掩码")
    void customKeysAndMask() {
        SensitiveDataSanitizer custom = SensitiveDataSanitizer.builder()
                .additionalKeys("pass", "passcode", "custom_token")
                .mask("[MASKED]")
                .build();

        assertThat(custom.sanitizeQuery("pass=123&custom_token=abc&safe=ok"))
                .isEqualTo("pass=[MASKED]&custom_token=[MASKED]&safe=ok");

        byte[] form = "user=tom&passcode=999&secret=xyz".getBytes(StandardCharsets.UTF_8);
        assertThat(custom.sanitizeBodySnippet(form, "application/x-www-form-urlencoded; charset=UTF-8"))
                .isEqualTo("user=tom&passcode=[MASKED]&secret=[MASKED]");
    }

    @Test
    @DisplayName("JSON 与表单请求体脱敏并按 UTF-8 字符边界安全截断至 2KB")
    void bodySanitizationWithUtf8SafeTruncation() {
        SensitiveDataSanitizer sanitizer = SensitiveDataSanitizer.defaults();

        byte[] json = "{\"user\":\"tom\",\"password\":\"p1\",\"apikey\":\"k1\",\"authorization\":\"Bearer z\"}"
                .getBytes(StandardCharsets.UTF_8);
        String jsonSnippet = sanitizer.sanitizeBodySnippet(json, "application/json");
        assertThat(jsonSnippet)
                .contains("\"user\":\"tom\"")
                .contains("\"password\":\"***\"")
                .contains("\"apikey\":\"***\"")
                .contains("\"authorization\":\"***\"")
                .doesNotContain("p1", "k1", "Bearer z");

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

        // 1. 转义引号 \" 不得提前结束匹配导致后半段明文泄露
        byte[] escaped = "{\"password\":\"ab\\\"cd\"}".getBytes(StandardCharsets.UTF_8);
        String sanitizedEscaped = sanitizer.sanitizeBodySnippet(escaped, "application/json");
        assertThat(sanitizedEscaped).isEqualTo("{\"password\":\"***\"}");
        assertThat(sanitizedEscaped).doesNotContain("ab", "cd");

        // 2. 截断恰好落在敏感值中间（缺失闭合引号）也不得泄露前缀明文
        byte[] truncatedMidSecret = "{\"u\":\"1\",\"password\":\"super-secret-value-123456\"}"
                .getBytes(StandardCharsets.UTF_8);
        String sanitizedTruncated = sanitizer.sanitizeBodySnippet(truncatedMidSecret, "application/json");
        assertThat(sanitizedTruncated).isEqualTo("{\"u\":\"1\",\"password\":\"***");
        assertThat(sanitizedTruncated).doesNotContain("super", "secret");
    }
}
