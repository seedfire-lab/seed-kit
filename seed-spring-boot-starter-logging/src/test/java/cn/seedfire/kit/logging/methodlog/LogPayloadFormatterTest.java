package cn.seedfire.kit.logging.methodlog;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.Principal;
import java.util.LinkedHashMap;
import java.util.Map;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.validation.BeanPropertyBindingResult;

import cn.seedfire.kit.core.security.LogMessageSanitizer;
import cn.seedfire.kit.core.security.SecretValue;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@link LogPayloadFormatter} 单元测试。
 */
class LogPayloadFormatterTest {

    @Test
    @DisplayName("自动跳过流、字节数组、文件与 Spring 容器对象，参数级忽略输出 <ignored>")
    void omitsStreamsAndIgnoredParameters() {
        LogPayloadFormatter formatter = new LogPayloadFormatter();
        Principal principal = () -> "alice";
        BeanPropertyBindingResult errors = new BeanPropertyBindingResult(new Object(), "target");

        String formatted = formatter.formatArgs(
                new String[]{"in", "out", "reader", "writer", "bytes", "buf", "file", "path", "res", "err", "user", "ignored"},
                new Object[]{
                        new ByteArrayInputStream(new byte[]{1, 2}),
                        new ByteArrayOutputStream(),
                        new StringReader("abc"),
                        new StringWriter(),
                        new byte[]{1, 2, 3},
                        ByteBuffer.allocate(4),
                        new File("demo.txt"),
                        Path.of("demo.txt"),
                        new ByteArrayResource(new byte[]{1}),
                        errors,
                        principal,
                        "should-not-appear"
                },
                new boolean[]{false, false, false, false, false, false, false, false, false, false, false, true},
                2048);

        assertThat(formatted)
                .contains("in=<omitted:ByteArrayInputStream>")
                .contains("out=<omitted:ByteArrayOutputStream>")
                .contains("reader=<omitted:StringReader>")
                .contains("writer=<omitted:StringWriter>")
                .contains("bytes=<omitted:byte[]>")
                .contains("buf=<omitted:HeapByteBuffer>")
                .contains("file=<omitted:File>")
                .contains("path=<omitted:")
                .contains("res=<omitted:ByteArrayResource>")
                .contains("err=<omitted:BeanPropertyBindingResult>")
                .contains("user=<omitted:")
                .contains("ignored=<ignored>")
                .doesNotContain("should-not-appear");
    }

    @Test
    @DisplayName("自引用循环对象与异常 toString 安全降级，绝不抛异常")
    void degradesGracefullyOnCircularReferenceAndBrokenToString() {
        LogPayloadFormatter formatter = new LogPayloadFormatter();

        CircularNode node = new CircularNode("root");
        node.self = node;
        String circularResult = formatter.formatResult(node, 256);
        assertThat(circularResult).contains("CircularNode(root)");

        BrokenObject broken = new BrokenObject();
        String brokenResult = formatter.formatResult(broken, 256);
        assertThat(brokenResult).isEqualTo("<unserializable:BrokenObject>");

        // 无 Jackson 降级路径
        LogPayloadFormatter noJacksonFormatter = new LogPayloadFormatter(LogMessageSanitizer::defaults, false);
        assertThat(noJacksonFormatter.formatResult(new SamplePayload("u1", "ok", SecretValue.of("raw")), 256))
                .contains("u1")
                .contains("[REDACTED]")
                .doesNotContain("raw");
    }

    @Test
    @DisplayName("SecretValue 顶层与嵌套序列化均保护为 [REDACTED]，且敏感键与手机号受总字节上限截断脱敏")
    void sanitizesSecretsPhonesAndEnforcesTotalMaxArgBytes() {
        LogPayloadFormatter formatter = new LogPayloadFormatter();

        // SecretValue 顶层与嵌套均不泄露明文且不被序列化为 {}
        String secretTop = formatter.formatResult(SecretValue.of("top-secret-key"), 256);
        assertThat(secretTop).isEqualTo("[REDACTED]");

        String secretNested = formatter.formatResult(
                new SamplePayload("u1", "13812345678", SecretValue.of("nested-secret-key")),
                256);
        assertThat(secretNested)
                .contains("\"[REDACTED]\"")
                .contains("138****5678")
                .doesNotContain("nested-secret-key")
                .doesNotContain("13812345678");

        // 标量敏感参数（含空格密码）、JSON 敏感键、多行日志注入转义
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("token", "tok_live_987654321");
        body.put("note", "line1\nFAKE LOG");
        String argsLog = formatter.formatArgs(
                new String[]{"username", "password", "body"},
                new Object[]{"alice", "my secret pass", body},
                new boolean[]{false, false, false},
                512);
        assertThat(argsLog)
                .contains("username=\"alice\"")
                .contains("password=***")
                .doesNotContain("my secret pass")
                .doesNotContain("tok_live_987654321")
                .doesNotContain("\n");

        // 总入参字节上限与跨截断边界手机号不漏脱敏
        String padding = "a".repeat(50);
        String bounded = formatter.formatArgs(
                new String[]{"p1", "mobile"},
                new Object[]{padding, "13987654321"},
                new boolean[]{false, false},
                64);
        assertThat(bounded.getBytes(StandardCharsets.UTF_8).length).isLessThanOrEqualTo(64);
        assertThat(bounded).doesNotContain("13987654321");
    }

    @Test
    @DisplayName("DTO 嵌套 byte[] / ByteBuffer 占位保护、C0 控制字符转义、超长密码预截断脱敏与无 Jackson 类加载隔离")
    void protectsNestedBinaryEscapesControlsPreTruncatesAndIsolatesJackson() {
        LogPayloadFormatter formatter = new LogPayloadFormatter();

        // 1) DTO 嵌套 byte[] 与 ByteBuffer 不触发 Base64 全量分配
        BinaryHolderDto dto = new BinaryHolderDto("doc-1", new byte[4096], ByteBuffer.allocate(1024));
        String dtoResult = formatter.formatResult(dto, 512);
        assertThat(dtoResult)
                .contains("\"doc-1\"")
                .contains("\"<omitted:byte[]>\"")
                .contains("\"<omitted:ByteBuffer>\"")
                .doesNotContain("AAAA");

        // 2) C0 / C1 控制字符（含 ANSI ESC \u001B、C1 CSI \u009B、NUL \u0000、DEL \u007F、\t）全部安全转义，孤立高代理不吞后续字符
        String ansiPayload = formatter.formatArgs(
                new String[]{"msg", "surrogate"},
                new Object[]{"hello\u001B[31mred\u009B0m\u0000\t\u007F", "\uD83DA"},
                new boolean[]{false, false},
                256);
        assertThat(ansiPayload)
                .contains("\\u001b[31mred\\u009b0m\\u0000\\t\\u007f")
                .contains("surrogate=\"\uD83DA\"")
                .doesNotContain("\u001B")
                .doesNotContain("\u009B")
                .doesNotContain("\u0000")
                .doesNotContain("\u007F");

        // 3) 超大字符串预截断左移，同时闭合引号确保超长含空格 password 依然被完整脱敏
        String hugePassword = "secret word " + "x".repeat(20_000);
        String maskedHuge = formatter.formatArgs(
                new String[]{"password", "tail"},
                new Object[]{hugePassword, "should-not-matter"},
                new boolean[]{false, false},
                128);
        assertThat(maskedHuge)
                .startsWith("password=***")
                .doesNotContain("secret word");

        // 4) FilteredClassLoader("tools.jackson") 真实无 Jackson 类路径隔离，不触发 NoClassDefFoundError
        ClassLoader noJacksonLoader = new FilteredClassLoader("tools.jackson");
        LogPayloadFormatter isolatedFormatter = new LogPayloadFormatter(LogMessageSanitizer::defaults, true, noJacksonLoader);
        assertThat(isolatedFormatter.isJacksonEnabled()).isFalse();
        assertThat(isolatedFormatter.formatResult(dto, 256)).contains("BinaryHolderDto");
    }

    private record BinaryHolderDto(
            String id,            // 文档 ID
            byte[] content,       // 嵌套字节数组
            ByteBuffer buffer     // 嵌套字节缓冲区
    ) {
    }

    private record SamplePayload(
            String userId,           // 用户 ID
            String phone,            // 手机号
            SecretValue credential   // 嵌套敏感凭据
    ) {
    }

    private static final class CircularNode {
        private final String name;
        private CircularNode self;

        private CircularNode(String name) {
            this.name = name;
        }

        public String getName() {
            return name;
        }

        public CircularNode getSelf() {
            return self;
        }

        @Override
        public String toString() {
            return "CircularNode(" + name + ")";
        }
    }

    private static final class BrokenObject {
        public String getBoom() {
            throw new IllegalStateException("getter boom");
        }

        @Override
        public String toString() {
            throw new IllegalStateException("toString boom");
        }
    }
}
