package cn.seedfire.kit.logging;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.InputStream;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.ZoneId;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import org.slf4j.event.KeyValuePair;
import org.springframework.mock.env.MockEnvironment;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.PatternLayout;
import ch.qos.logback.classic.spi.LoggingEvent;
import ch.qos.logback.classic.util.LogbackMDCAdapter;
import cn.seedfire.kit.core.security.LogMessageSanitizer;
import cn.seedfire.kit.core.trace.TraceIds;

class SeedJsonLogFormatterTest {

    private final LoggerContext loggerContext = createLoggerContext();

    private static LoggerContext createLoggerContext() {
        LoggerContext context = new LoggerContext();
        context.setMDCAdapter(new LogbackMDCAdapter());
        return context;
    }

    @Test
    void formatsCompleteSingleLineJsonMatchingContract() {
        SeedJsonLogFormatter formatter = SeedJsonLogFormatter.create(
                "seednotify-backend",
                "prod",
                ZoneId.of("Asia/Shanghai"),
                40,
                LogMessageSanitizer.defaults());

        Logger logger = loggerContext.getLogger("cn.seedfire.notify.channel.SmsChannelDispatcher");
        LoggingEvent event = new LoggingEvent(
                Logger.FQCN,
                logger,
                Level.ERROR,
                "SMS dispatch failed for target=13812345678, Authorization: Bearer secretTok\nline2",
                new SocketTimeoutException("Read timed out for password=dbSecret"),
                null);
        event.setThreadName("virtual-42");
        event.setMDCPropertyMap(Map.of(
                TraceIds.MDC_TRACE_ID, "01JQ7Z4X9M2K8P3V6N5R7T8W9Y",
                TraceIds.MDC_SPAN_ID, "span-001",
                "routeCode", "sms-aliyun",
                "password", "shouldBeMasked"));
        event.addKeyValuePair(new KeyValuePair("bizId", "msg_202612190001"));
        event.addKeyValuePair(new KeyValuePair("costMs", 3012));

        String json = formatter.format(event);

        // 严格单行 JSON（仅末尾一个换行符）
        assertThat(json).endsWith("\n");
        String singleLine = json.substring(0, json.length() - 1);
        assertThat(singleLine).doesNotContain("\n").doesNotContain("\r").doesNotContain("\t");

        // 全称字段契约与类名压缩（%logger{40}）
        assertThat(singleLine)
                .contains("\"timestamp\":\"")
                .contains("+08:00\"")
                .contains("\"level\":\"ERROR\"")
                .contains("\"service\":\"seednotify-backend\"")
                .contains("\"env\":\"prod\"")
                .contains("\"traceId\":\"01JQ7Z4X9M2K8P3V6N5R7T8W9Y\"")
                .contains("\"spanId\":\"span-001\"")
                .contains("\"thread\":\"virtual-42\"")
                .contains("\"logger\":\"c.s.notify.channel.SmsChannelDispatcher\"")
                .contains("\"message\":\"SMS dispatch failed for target=138****5678, Authorization: Bearer ***\\nline2\"")
                .contains("\"exception\":{")
                .contains("\"type\":\"java.net.SocketTimeoutException\"")
                .contains("\"message\":\"Read timed out for password=***\"")
                .contains("\"stack\":\"java.net.SocketTimeoutException: Read timed out for password=***")
                .contains("\"extra\":{")
                .contains("\"routeCode\":\"sms-aliyun\"")
                .contains("\"password\":\"***\"")
                .contains("\"bizId\":\"msg_202612190001\"")
                .contains("\"costMs\":3012")
                .doesNotContain("13812345678")
                .doesNotContain("secretTok")
                .doesNotContain("dbSecret")
                .doesNotContain("shouldBeMasked");
    }

    @Test
    void omitsOptionalFieldsWhenAbsent() {
        SeedJsonLogFormatter formatter = SeedJsonLogFormatter.create(
                "seedgate-engine",
                "prod",
                ZoneId.of("UTC"),
                40,
                LogMessageSanitizer.defaults());

        Logger logger = loggerContext.getLogger("cn.seedfire.gate.HealthLogger");
        LoggingEvent event = new LoggingEvent(Logger.FQCN, logger, Level.INFO, "Ready", null, null);
        event.setThreadName("main");

        String json = formatter.format(event);

        assertThat(json)
                .contains("\"service\":\"seedgate-engine\"")
                .contains("\"message\":\"Ready\"")
                .doesNotContain("\"traceId\"")
                .doesNotContain("\"spanId\"")
                .doesNotContain("\"exception\"")
                .doesNotContain("\"extra\"");
    }

    @Test
    void resolvesServiceEnvWithMultiProfilePriorityAndYamlListSanitizerOptionsFromEnvironment() {
        MockEnvironment environment = new MockEnvironment()
                .withProperty("spring.application.name", "seedpay-backend")
                .withProperty("seed.logging.additional-sensitive-keys[0]", "cvv")
                .withProperty("seed.logging.additional-sensitive-keys[1]", "pin")
                .withProperty("seed.logging.max-stack-trace-bytes", "96");
        // 多 Profile 并存时优先识别 docker / prod 作为 env，避免与 JSON 输出形态错位
        environment.setActiveProfiles("local", "docker");

        SeedJsonLogFormatter formatter = new SeedJsonLogFormatter(environment);
        Logger logger = loggerContext.getLogger("cn.seedfire.pay.PayService");
        LoggingEvent event = new LoggingEvent(
                Logger.FQCN,
                logger,
                Level.WARN,
                "Card verify failed: cvv=987, pin=123456",
                new IllegalStateException("payment failed"),
                null);
        event.setThreadName("http-1");

        String json = formatter.format(event);

        assertThat(json)
                .contains("\"service\":\"seedpay-backend\"")
                .contains("\"env\":\"docker\"")
                .contains("cvv=***, pin=***")
                .doesNotContain("987")
                .doesNotContain("123456");
    }

    @Test
    void handlesMultipleKeyValuePairsWithoutMdc() {
        SeedJsonLogFormatter formatter = SeedJsonLogFormatter.create(
                "seedops-core",
                "demo",
                ZoneId.of("Asia/Shanghai"),
                40,
                LogMessageSanitizer.defaults());

        Logger logger = loggerContext.getLogger("cn.seedfire.ops.AuditLogger");
        LoggingEvent event = new LoggingEvent(Logger.FQCN, logger, Level.INFO, "Audit fallback", null, null);
        event.setThreadName("worker-1");
        event.setKeyValuePairs(List.of(
                new KeyValuePair(TraceIds.MDC_TRACE_ID, "dup-trace-should-skip"),
                new KeyValuePair(TraceIds.MDC_SPAN_ID, "dup-span-should-skip"),
                new KeyValuePair("auditFallback", true)));

        String json = formatter.format(event);

        assertThat(json)
                .contains("\"extra\":{\"auditFallback\":true}")
                .doesNotContain("dup-trace-should-skip")
                .doesNotContain("dup-span-should-skip");
    }

    @Test
    void compatTemplateRendersRfc8259SingleLineJsonEscapingTabsQuotesAndNewlines() throws Exception {
        String xml;
        try (InputStream in = getClass().getClassLoader().getResourceAsStream("logback-seed-compat.xml")) {
            assertThat(in).isNotNull();
            xml = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        Matcher matcher = Pattern.compile("<pattern>(\\{\"timestamp\".*?)</pattern>").matcher(xml);
        assertThat(matcher.find()).isTrue();
        String jsonPattern = matcher.group(1)
                .replace("${SEED_SERVICE}", "seedmind-backend")
                .replace("${SEED_ENV}", "prod");

        PatternLayout layout = new PatternLayout();
        layout.setContext(loggerContext);
        layout.setPattern(jsonPattern);
        layout.start();

        Logger logger = loggerContext.getLogger("cn.seedfire.mind.SearchService");
        LoggingEvent event = new LoggingEvent(
                Logger.FQCN,
                logger,
                Level.ERROR,
                "Query \"kb\"\tfailed\nline2",
                new IllegalStateException("boom\t\"quoted\""),
                null);
        event.setThreadName("http-1");
        event.setMDCPropertyMap(Map.of(TraceIds.MDC_TRACE_ID, "01JQ7Z4X9M2K8P3V6N5R7T8W9Y"));

        String rendered = layout.doLayout(event);
        assertThat(rendered).endsWith("\n");
        String singleLine = rendered.substring(0, rendered.length() - 1);

        // RFC 8259 严格约束：JSON 字符串内严禁出现未转义的原始控制字符（\t / \r / \n）
        assertThat(singleLine).doesNotContain("\t").doesNotContain("\r").doesNotContain("\n");
        assertThat(singleLine)
                .startsWith("{\"timestamp\":\"")
                .endsWith("}")
                .contains("\"service\":\"seedmind-backend\"")
                .contains("\"env\":\"prod\"")
                .contains("\"traceId\":\"01JQ7Z4X9M2K8P3V6N5R7T8W9Y\"")
                .contains("\"message\":\"Query \\\"kb\\\"\\tfailed\\nline2\"")
                .contains(",\"exception\":{\"stack\":\"java.lang.IllegalStateException: boom\\t\\\"quoted\\\"\\n\\tat ");
    }
}
