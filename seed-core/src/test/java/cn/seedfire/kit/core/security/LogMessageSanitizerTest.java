package cn.seedfire.kit.core.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.jupiter.api.Test;

class LogMessageSanitizerTest {

    private final LogMessageSanitizer sanitizer = LogMessageSanitizer.defaults();

    @Test
    void returnsSameReferenceOnFastPathWithoutSensitiveHints() {
        String clean = "Order created successfully, orderId=ORD_20261219, costMs=42";
        assertThat(sanitizer.sanitize(clean)).isSameAs(clean);
        assertThat(sanitizer.sanitizeMessage(clean)).isSameAs(clean);

        // 包含 ak/sk 子串的普通键（disk/mask/task）同样走零正则快路径
        String nonSensitiveSubstrings = "task=normalTask, disk=80%, mask: true, ask=false";
        assertThat(sanitizer.sanitize(nonSensitiveSubstrings)).isSameAs(nonSensitiveSubstrings);

        assertThat(sanitizer.sanitize(null)).isNull();
        assertThat(sanitizer.sanitize("")).isEmpty();
        assertThat(sanitizer.sanitizeStackTrace(null)).isNull();
    }

    @Test
    void masksChineseMobileNumbersIncludingE164WithoutFalsePositives() {
        assertThat(sanitizer.sanitize("SMS dispatch failed for target=13812345678, provider=aliyun"))
                .isEqualTo("SMS dispatch failed for target=138****5678, provider=aliyun");
        assertThat(sanitizer.sanitize("国际格式 target=+8613812345678 与 +86-15900112233"))
                .isEqualTo("国际格式 target=+86138****5678 与 +86-159****2233");
        assertThat(sanitizer.sanitize("用户手机号15900112233绑定成功"))
                .isEqualTo("用户手机号159****2233绑定成功");

        // 13 位时间戳、19 位雪花 ID、带字母前缀的业务编号不应误伤
        String nonPhones = "ts=1734567890123, snowflake=1381234567890123456, code=ORD13812345678";
        assertThat(sanitizer.sanitize(nonPhones)).isEqualTo(nonPhones);
    }

    @Test
    void masksChineseIdCardsIncludingTrailingX() {
        assertThat(sanitizer.sanitize("Verify failed for idCard=44030119950815123X, result=deny"))
                .isEqualTo("Verify failed for idCard=440301********123X, result=deny");
        assertThat(sanitizer.sanitize("身份证号 110101200001014321 校验通过"))
                .isEqualTo("身份证号 110101********4321 校验通过");
    }

    @Test
    void masksBearerBasicAndRawJwtWithoutFalsePositivesOnPlainEnglish() {
        assertThat(sanitizer.sanitize("Authorization: Bearer abc.def.ghi"))
                .isEqualTo("Authorization: Bearer ***");
        assertThat(sanitizer.sanitize("authorization=bearer simpletoken"))
                .isEqualTo("authorization=bearer ***");
        assertThat(sanitizer.sanitize("header=Basic dXNlcjpwYXNz"))
                .isEqualTo("header=Basic ***");

        String jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyXzEifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        assertThat(sanitizer.sanitize("Raw token detected: " + jwt + " in request"))
                .isEqualTo("Raw token detected: *** in request");

        // 普通英文日志不应误伤
        String plainBasic = "basic configuration loaded successfully";
        assertThat(sanitizer.sanitize(plainBasic)).isSameAs(plainBasic);
        assertThat(sanitizer.sanitize("Bearer token expired, retrying"))
                .isEqualTo("Bearer token expired, retrying");
        assertThat(sanitizer.sanitize("Basic Authentication required for admin"))
                .isEqualTo("Basic Authentication required for admin");
    }

    @Test
    void delegatesJsonAndMasksPlainTextKeyValuePairs() {
        String jsonLog = "Payload: {\"username\":\"alice\",\"password\":\"s3cr3t\",\"api_key\":\"k_123\"}";
        assertThat(sanitizer.sanitize(jsonLog))
                .isEqualTo("Payload: {\"username\":\"alice\",\"password\":\"***\",\"api_key\":\"***\"}");

        String kvLog = "Auth failed: password=myPass123, token='tok_999', ak: AKIA12345, task=normalTask";
        assertThat(sanitizer.sanitize(kvLog))
                .isEqualTo("Auth failed: password=***, token=***, ak: ***, task=normalTask");
    }

    @Test
    void masksMixedSensitiveContentInSingleLine() {
        String mixed = "User +8613812345678 failed with Authorization: Bearer secretTok and {\"secret\":\"top\"}";
        assertThat(sanitizer.sanitize(mixed))
                .isEqualTo("User +86138****5678 failed with Authorization: Bearer *** and {\"secret\":\"***\"}");
    }

    @Test
    void truncatesMessageAndStackTraceSafelyAtUtf8AndSensitiveBoundary() {
        LogMessageSanitizer small = LogMessageSanitizer.builder()
                .maxMessageBytes(20)
                .maxStackTraceBytes(64)
                .build();

        // 中文字符占 3 字节，20 字节最多保留 6 个汉字（18 字节），绝不产生 U+FFFD 乱码
        String chinese = "星火工具集统一日志安全截断测试消息";
        String truncatedMsg = small.sanitizeMessage(chinese);
        assertThat(truncatedMsg.getBytes(StandardCharsets.UTF_8).length).isLessThanOrEqualTo(20);
        assertThat(truncatedMsg).doesNotContain("\uFFFD");
        assertThat(truncatedMsg).isEqualTo("星火工具集统");

        // 手机号横跨 20 字节截断边界时，因预留窗口先脱敏再截断，中间 4 位不会被暴露
        String boundaryPhone = "prefix_1234_13899887766_suffix";
        String truncatedBoundary = small.sanitizeMessage(boundaryPhone);
        assertThat(truncatedBoundary.getBytes(StandardCharsets.UTF_8).length).isLessThanOrEqualTo(20);
        assertThat(truncatedBoundary).isEqualTo("prefix_1234_138****7");
        assertThat(truncatedBoundary).doesNotContain("9988");

        // 裸 JWT 横跨截断边界时，因 512B 预留窗口完整命中后再截断，不暴露明文 Header/Payload
        String boundaryJwt = "tok=" + "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyXzEyMzQ1Njc4OTAifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        String truncatedJwt = small.sanitizeMessage(boundaryJwt);
        assertThat(truncatedJwt.getBytes(StandardCharsets.UTF_8).length).isLessThanOrEqualTo(20);
        assertThat(truncatedJwt).isEqualTo("tok=***").doesNotContain("eyJhbGci");

        String stack = "java.lang.IllegalStateException: password=superSecretValue\n"
                + "\tat cn.seedfire.demo.Service.run(Service.java:42)\n"
                + "\tat cn.seedfire.demo.Main.main(Main.java:10)";
        String truncatedStack = small.sanitizeStackTrace(stack);
        assertThat(truncatedStack.getBytes(StandardCharsets.UTF_8).length).isLessThanOrEqualTo(64);
        assertThat(truncatedStack).contains("password=***").doesNotContain("superSecretValue");
    }

    @Test
    void supportsCustomStructuredSanitizerAndFeatureToggles() {
        SensitiveDataSanitizer customStructured = SensitiveDataSanitizer.builder()
                .sensitiveKeys(List.of("pin"))
                .mask("[REDACTED]")
                .build();
        LogMessageSanitizer custom = LogMessageSanitizer.builder()
                .structuredSanitizer(customStructured)
                .maskPhoneNumbers(false)
                .maskIdCards(false)
                .maskAuthTokens(false)
                .build();

        assertThat(custom.sanitize("pin=8848, phone=13812345678, Bearer secretTok"))
                .isEqualTo("pin=[REDACTED], phone=13812345678, Bearer secretTok");
    }

    @Test
    void rejectsInvalidByteLimits() {
        assertThatThrownBy(() -> LogMessageSanitizer.builder().maxMessageBytes(0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> LogMessageSanitizer.builder().maxStackTraceBytes(-1))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> sanitizer.sanitizeAndTruncateUtf8("abc", 0))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
