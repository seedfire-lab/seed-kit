package cn.seedfire.kit.logging;

import java.util.ArrayList;
import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;

import cn.seedfire.kit.core.security.LogMessageSanitizer;

/**
 * SeedKit 统一日志基线配置属性（前缀 {@code seed.logging}）。
 */
@ConfigurationProperties(prefix = "seed.logging")
public class SeedLoggingProperties {

    /** 是否启用 SeedKit 统一日志自动装配与环境默认配置。 */
    private boolean enabled = true;

    /** 服务标识（默认取 {@code spring.application.name}，应与部署蓝图容器名一致）。 */
    private String service;

    /** 运行环境标识（默认取当前首个激活的 Spring Profile，如 {@code dev} / {@code prod}）。 */
    private String env;

    /** 控制台输出模式：{@code auto}（按 Profile 自动切换）、{@code json} 或 {@code console}。 */
    private Format format = Format.AUTO;

    /** 单条日志正文最大 UTF-8 字节数（默认 8KB）。 */
    private int maxMessageBytes = LogMessageSanitizer.DEFAULT_MAX_MESSAGE_BYTES;

    /** 异常堆栈最大 UTF-8 字节数（默认 4KB）。 */
    private int maxStackTraceBytes = LogMessageSanitizer.DEFAULT_MAX_STACK_TRACE_BYTES;

    /** Logger 类名缩写目标长度（默认 40，对应 Logback {@code %logger{40}} 算法）。 */
    private int loggerAbbreviateLength = 40;

    /** 是否启用中国大陆手机号脱敏。 */
    private boolean maskPhoneNumbers = true;

    /** 是否启用中国大陆 18 位身份证号脱敏。 */
    private boolean maskIdCards = true;

    /** 是否启用认证凭据（Bearer / Basic / JWT）脱敏。 */
    private boolean maskAuthTokens = true;

    /** 是否为定时任务调度器自动挂载 {@link ScheduledTraceTaskDecorator}（默认开启，自定义调度装饰器时可关闭）。 */
    private boolean scheduledTraceEnabled = true;

    /** 追加的业务自定义敏感字段名（忽略大小写）。 */
    private List<String> additionalSensitiveKeys = new ArrayList<>();

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getService() {
        return service;
    }

    public void setService(String service) {
        this.service = service;
    }

    public String getEnv() {
        return env;
    }

    public void setEnv(String env) {
        this.env = env;
    }

    public Format getFormat() {
        return format;
    }

    public void setFormat(Format format) {
        this.format = format != null ? format : Format.AUTO;
    }

    public int getMaxMessageBytes() {
        return maxMessageBytes;
    }

    public void setMaxMessageBytes(int maxMessageBytes) {
        this.maxMessageBytes = maxMessageBytes;
    }

    public int getMaxStackTraceBytes() {
        return maxStackTraceBytes;
    }

    public void setMaxStackTraceBytes(int maxStackTraceBytes) {
        this.maxStackTraceBytes = maxStackTraceBytes;
    }

    public int getLoggerAbbreviateLength() {
        return loggerAbbreviateLength;
    }

    public void setLoggerAbbreviateLength(int loggerAbbreviateLength) {
        this.loggerAbbreviateLength = loggerAbbreviateLength;
    }

    public boolean isMaskPhoneNumbers() {
        return maskPhoneNumbers;
    }

    public void setMaskPhoneNumbers(boolean maskPhoneNumbers) {
        this.maskPhoneNumbers = maskPhoneNumbers;
    }

    public boolean isMaskIdCards() {
        return maskIdCards;
    }

    public void setMaskIdCards(boolean maskIdCards) {
        this.maskIdCards = maskIdCards;
    }

    public boolean isMaskAuthTokens() {
        return maskAuthTokens;
    }

    public void setMaskAuthTokens(boolean maskAuthTokens) {
        this.maskAuthTokens = maskAuthTokens;
    }

    public boolean isScheduledTraceEnabled() {
        return scheduledTraceEnabled;
    }

    public void setScheduledTraceEnabled(boolean scheduledTraceEnabled) {
        this.scheduledTraceEnabled = scheduledTraceEnabled;
    }

    public List<String> getAdditionalSensitiveKeys() {
        return additionalSensitiveKeys;
    }

    public void setAdditionalSensitiveKeys(List<String> additionalSensitiveKeys) {
        this.additionalSensitiveKeys = additionalSensitiveKeys != null ? additionalSensitiveKeys : new ArrayList<>();
    }

    /** 控制台输出形态枚举。 */
    public enum Format {
        /** 按 Profile 自动切换：{@code docker} / {@code prod} 输出单行 JSON，其余输出彩色可读文本。 */
        AUTO,
        /** 强制输出单行结构化 JSON。 */
        JSON,
        /** 强制输出彩色单行可读文本。 */
        CONSOLE
    }
}
