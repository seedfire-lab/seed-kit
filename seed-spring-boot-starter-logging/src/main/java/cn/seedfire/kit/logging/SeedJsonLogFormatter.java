package cn.seedfire.kit.logging;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import org.slf4j.event.KeyValuePair;
import org.springframework.boot.json.JsonWriter;
import org.springframework.boot.logging.structured.StructuredLogFormatter;
import org.springframework.core.env.Environment;

import ch.qos.logback.classic.pattern.TargetLengthBasedClassNameAbbreviator;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.IThrowableProxy;
import ch.qos.logback.classic.spi.ThrowableProxyUtil;
import cn.seedfire.kit.core.security.LogMessageSanitizer;
import cn.seedfire.kit.core.trace.TraceIds;

/**
 * 星火生态统一单行 JSON 结构化日志格式化器（实现 Spring Boot {@link StructuredLogFormatter}）。
 *
 * <p>基于 Spring Boot 内置 {@link JsonWriter} 序列化，零额外 JSON 依赖，严格遵循统一字段契约：
 * {@code timestamp}、{@code level}、{@code service}、{@code env}、{@code traceId}、{@code spanId}、
 * {@code thread}、{@code logger}（{@code TargetLengthBasedClassNameAbbreviator(40)}）、
 * {@code message}、{@code exception{type,message,stack}}、{@code extra}。
 *
 * <p><b>配置说明</b>：本类由 Spring Boot 日志系统在应用容器初始化前通过 {@link Environment} 实例化，
 * 脱敏与截断行为直接读取 {@code seed.logging.*} 配置项（不经由 Spring 容器中的自定义 {@link LogMessageSanitizer} Bean 覆盖）；
 * {@code extra} 保留 MDC / SLF4J Fluent API 原始键名不做热路径重命名，业务写入键名应遵循 {@code camelCase} 约定。
 */
public final class SeedJsonLogFormatter implements StructuredLogFormatter<ILoggingEvent> {

    private static final DateTimeFormatter ISO_OFFSET_MILLIS =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSSXXX");                             // 带时区偏移毫秒时间戳格式
    private static final int DEFAULT_LOGGER_ABBREVIATE_LENGTH = 40;                                  // Logger 类名默认缩写目标长度
    private static final String DEFAULT_SERVICE = "unknown-service";                                 // 缺省服务标识
    private static final String DEFAULT_ENV = "default";                                             // 缺省运行环境标识
    private static final List<String> PREFERRED_ENV_PROFILES = List.of("prod", "docker", "demo");    // 多 Profile 并存时优先识别的环境名

    private final String service;                                             // 服务名
    private final String env;                                                 // 环境标识
    private final ZoneId zoneId;                                              // 时间戳渲染时区
    private final TargetLengthBasedClassNameAbbreviator loggerAbbreviator;    // Logback 类名缩写器
    private final LogMessageSanitizer sanitizer;                              // 日志正文与堆栈脱敏器
    private final Set<String> sensitiveKeys;                                  // 小写敏感键集合（用于 extra 脱敏）
    private final String mask;                                                // 脱敏替换掩码
    private final JsonWriter<ILoggingEvent> writer;                           // Spring Boot 内置 JSON 写入器

    /**
     * 供 Spring Boot {@code logging.structured.format.console=cn.seedfire.kit.logging.SeedJsonLogFormatter}
     * 自动实例化使用的构造函数。
     *
     * @param environment Spring 环境对象（可为 {@code null}）
     */
    public SeedJsonLogFormatter(Environment environment) {
        this(environment, SeedLogSanitizerFactory.bindProperties(environment));
    }

    private SeedJsonLogFormatter(Environment environment, SeedLoggingProperties properties) {
        this(
                resolveService(environment, properties),
                resolveEnv(environment, properties),
                ZoneId.systemDefault(),
                properties.getLoggerAbbreviateLength() > 0
                        ? properties.getLoggerAbbreviateLength()
                        : DEFAULT_LOGGER_ABBREVIATE_LENGTH,
                SeedLogSanitizerFactory.fromProperties(properties));
    }

    private SeedJsonLogFormatter(String service,
                                 String env,
                                 ZoneId zoneId,
                                 int loggerAbbreviateLength,
                                 LogMessageSanitizer sanitizer) {
        this.service = (service == null || service.isBlank()) ? DEFAULT_SERVICE : service.strip();
        this.env = (env == null || env.isBlank()) ? DEFAULT_ENV : env.strip();
        this.zoneId = Objects.requireNonNull(zoneId, "zoneId must not be null");
        this.loggerAbbreviator = new TargetLengthBasedClassNameAbbreviator(Math.max(1, loggerAbbreviateLength));
        this.sanitizer = Objects.requireNonNull(sanitizer, "sanitizer must not be null");
        this.sensitiveKeys = sanitizer.structuredSanitizer().sensitiveKeys();
        this.mask = sanitizer.structuredSanitizer().mask();
        this.writer = JsonWriter.of(this::writeEvent).withNewLineAtEnd();
    }

    /**
     * 创建显式参数的格式化器实例（便于测试或独立编程式装配）。
     *
     * @param service                服务标识
     * @param env                    运行环境标识
     * @param zoneId                 时间戳渲染时区
     * @param loggerAbbreviateLength Logger 类名缩写目标长度
     * @param sanitizer              日志脱敏器
     * @return 结构化 JSON 日志格式化器
     */
    public static SeedJsonLogFormatter create(String service,
                                              String env,
                                              ZoneId zoneId,
                                              int loggerAbbreviateLength,
                                              LogMessageSanitizer sanitizer) {
        return new SeedJsonLogFormatter(service, env, zoneId, loggerAbbreviateLength, sanitizer);
    }

    @Override
    public String format(ILoggingEvent event) {
        return this.writer.writeToString(event);
    }

    // ---------- JSON 字段装配与脱敏 ----------

    private void writeEvent(JsonWriter.Members<ILoggingEvent> members) {
        members.add("timestamp", this::formatTimestamp);
        members.add("level", event -> event.getLevel() != null ? event.getLevel().toString() : "INFO");
        members.add("service", this.service);
        members.add("env", this.env);
        members.add("traceId", event -> readMdcValue(event, TraceIds.MDC_TRACE_ID)).whenNotNull();
        members.add("spanId", event -> readMdcValue(event, TraceIds.MDC_SPAN_ID)).whenNotNull();
        members.add("thread", event -> nonNull(event.getThreadName()));
        members.add("logger", this::abbreviateLogger);
        members.add("message", this::formatSanitizedMessage);
        members.add("exception", ILoggingEvent::getThrowableProxy)
                .whenNotNull()
                .as(this::extractExceptionFields);
        members.add("extra", this::extractExtraFields).whenNotNull();
    }

    private String formatTimestamp(ILoggingEvent event) {
        return ISO_OFFSET_MILLIS.format(Instant.ofEpochMilli(event.getTimeStamp()).atZone(this.zoneId));
    }

    private String abbreviateLogger(ILoggingEvent event) {
        var loggerName = event.getLoggerName();
        if (loggerName == null || loggerName.isEmpty()) {
            return "";
        }
        return this.loggerAbbreviator.abbreviate(loggerName);
    }

    private String formatSanitizedMessage(ILoggingEvent event) {
        var formattedMessage = event.getFormattedMessage();
        return formattedMessage == null ? "" : this.sanitizer.sanitizeMessage(formattedMessage);
    }

    private Map<String, Object> extractExceptionFields(IThrowableProxy throwableProxy) {
        Map<String, Object> exceptionFields = new LinkedHashMap<>(4);
        exceptionFields.put("type", nonNull(throwableProxy.getClassName()));
        if (throwableProxy.getMessage() != null) {
            exceptionFields.put("message", this.sanitizer.sanitizeMessage(throwableProxy.getMessage()));
        }
        var renderedStack = ThrowableProxyUtil.asString(throwableProxy);
        var trimmedStack = renderedStack != null ? renderedStack.stripTrailing() : "";
        if (!trimmedStack.isEmpty()) {
            exceptionFields.put("stack", this.sanitizer.sanitizeStackTrace(trimmedStack));
        }
        return exceptionFields;
    }

    private Map<String, Object> extractExtraFields(ILoggingEvent event) {
        Map<String, String> mdcMap = event.getMDCPropertyMap();
        List<KeyValuePair> kvPairs = event.getKeyValuePairs();
        boolean hasMdc = mdcMap != null && !mdcMap.isEmpty();
        boolean hasKv = kvPairs != null && !kvPairs.isEmpty();
        if (!hasMdc && !hasKv) {
            return null;
        }

        Map<String, Object> extraFields = new LinkedHashMap<>();
        if (hasMdc) {
            collectMdcExtras(mdcMap, extraFields);
        }
        if (hasKv) {
            collectKeyValueExtras(kvPairs, extraFields);
        }
        return extraFields.isEmpty() ? null : extraFields;
    }

    private void collectMdcExtras(Map<String, String> mdcMap, Map<String, Object> extraFields) {
        for (Map.Entry<String, String> entry : mdcMap.entrySet()) {
            var key = entry.getKey();
            var value = entry.getValue();
            if (isSkippedExtraKey(key) || value == null) {
                continue;
            }
            extraFields.put(key, sanitizeExtraValue(key, value));
        }
    }

    private void collectKeyValueExtras(List<KeyValuePair> kvPairs, Map<String, Object> extraFields) {
        for (KeyValuePair pair : kvPairs) {
            if (pair == null || isSkippedExtraKey(pair.key) || pair.value == null) {
                continue;
            }
            extraFields.put(pair.key, sanitizeExtraValue(pair.key, pair.value));
        }
    }

    private Object sanitizeExtraValue(String key, Object value) {
        if (this.sensitiveKeys.contains(key.strip().toLowerCase(Locale.ROOT))) {
            return this.mask;
        }
        if (value instanceof Number || value instanceof Boolean) {
            return value;
        }
        return this.sanitizer.sanitizeMessage(String.valueOf(value));
    }

    private static boolean isSkippedExtraKey(String key) {
        return key == null || key.isBlank()
                || TraceIds.MDC_TRACE_ID.equals(key)
                || TraceIds.MDC_SPAN_ID.equals(key);
    }

    private static String readMdcValue(ILoggingEvent event, String key) {
        Map<String, String> mdcMap = event.getMDCPropertyMap();
        if (mdcMap == null || mdcMap.isEmpty()) {
            return null;
        }
        var value = mdcMap.get(key);
        return (value == null || value.isBlank()) ? null : value;
    }

    private static String nonNull(String value) {
        return value != null ? value : "";
    }

    private static String resolveService(Environment environment, SeedLoggingProperties properties) {
        if (properties != null && properties.getService() != null && !properties.getService().isBlank()) {
            return properties.getService().strip();
        }
        if (environment != null) {
            var appName = environment.getProperty("spring.application.name");
            if (appName != null && !appName.isBlank()) {
                return appName.strip();
            }
        }
        return DEFAULT_SERVICE;
    }

    private static String resolveEnv(Environment environment, SeedLoggingProperties properties) {
        if (properties != null && properties.getEnv() != null && !properties.getEnv().isBlank()) {
            return properties.getEnv().strip();
        }
        if (environment == null) {
            return DEFAULT_ENV;
        }
        String[] activeProfiles = environment.getActiveProfiles();
        if (activeProfiles.length == 0) {
            return DEFAULT_ENV;
        }

        // 多 Profile 并存（如 local,docker / local,prod）时优先匹配代表部署环境的 Profile
        for (String preferred : PREFERRED_ENV_PROFILES) {
            for (String profile : activeProfiles) {
                if (profile != null && preferred.equalsIgnoreCase(profile.strip())) {
                    return preferred;
                }
            }
        }
        for (String profile : activeProfiles) {
            if (profile != null && !profile.isBlank()) {
                return profile.strip();
            }
        }
        return DEFAULT_ENV;
    }
}
