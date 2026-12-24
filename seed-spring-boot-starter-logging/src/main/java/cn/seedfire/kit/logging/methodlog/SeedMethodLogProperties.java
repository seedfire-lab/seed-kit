package cn.seedfire.kit.logging.methodlog;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * 轻量方法与接口日志切面配置属性（前缀 {@code seed.logging.method-log}）。
 *
 * <p>默认关闭（{@code enabled=false}）以保障存量服务零侵入；仅在开启时由 {@link SeedMethodLogAutoConfiguration}
 * 通过 Spring Boot {@code Binder} 单一路径绑定并执行 {@link #validate()} 启动期集中校验（不在容器中额外注册未校验 Bean），
 * 且独立于 {@link cn.seedfire.kit.logging.SeedLoggingProperties} 避免干扰容器初始化前的日志系统绑定。
 *
 * @since 0.5.1
 */
@ConfigurationProperties(prefix = "seed.logging.method-log")
public class SeedMethodLogProperties {

    /** 入参/出参 UTF-8 截断上限允许下界（字节）。 */
    public static final int MIN_PAYLOAD_BYTES = 64;

    /** 入参/出参 UTF-8 截断上限允许上界（字节）。 */
    public static final int MAX_PAYLOAD_BYTES = 16_384;

    private boolean enabled = false;                             // 总开关（默认关闭，零侵入）
    private boolean controllerEnabled = true;                    // 开启总开关后是否自动拦截 @Controller/@RestController
    private MethodLogLevel controllerLevel = MethodLogLevel.INFO;// Controller 默认日志级别（高 QPS 生产建议调为 DEBUG）
    private MethodLogLevel methodLevel = MethodLogLevel.DEBUG;   // 非 Controller 方法的 @LogMethod 默认级别（Controller 公共方法继承 controller-level）
    private boolean logArgs = true;                              // 是否默认打印入参
    private boolean logResult = true;                            // 是否默认打印返回值
    private int maxArgBytes = 1024;                              // 整条入参 payload 总 UTF-8 字节上限 [64, 16384]
    private int maxResultBytes = 512;                            // 返回值 UTF-8 字节上限 [64, 16384]
    private long slowWarnMs = 2000L;                             // 慢调用 WARN 阈值（ms，0 关闭）
    private long slowErrorMs = 10000L;                           // 慢调用 ERROR 阈值（ms，0 关闭，开启时须 >= slowWarnMs）

    /** 校验全部单字段范围与跨字段约束（非法配置启动期快速失败）。 */
    public void validate() {
        if (controllerLevel == null) {
            throw new IllegalArgumentException("seed.logging.method-log.controller-level must not be null");
        }
        if (methodLevel == null) {
            throw new IllegalArgumentException("seed.logging.method-log.method-level must not be null");
        }
        if (maxArgBytes < MIN_PAYLOAD_BYTES || maxArgBytes > MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException(
                    "seed.logging.method-log.max-arg-bytes must be between "
                            + MIN_PAYLOAD_BYTES + " and " + MAX_PAYLOAD_BYTES + ": " + maxArgBytes);
        }
        if (maxResultBytes < MIN_PAYLOAD_BYTES || maxResultBytes > MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException(
                    "seed.logging.method-log.max-result-bytes must be between "
                            + MIN_PAYLOAD_BYTES + " and " + MAX_PAYLOAD_BYTES + ": " + maxResultBytes);
        }
        if (slowWarnMs < 0) {
            throw new IllegalArgumentException(
                    "seed.logging.method-log.slow-warn-ms must not be negative: " + slowWarnMs);
        }
        if (slowErrorMs < 0) {
            throw new IllegalArgumentException(
                    "seed.logging.method-log.slow-error-ms must not be negative: " + slowErrorMs);
        }
        if (slowWarnMs > 0 && slowErrorMs > 0 && slowErrorMs < slowWarnMs) {
            throw new IllegalArgumentException(
                    "seed.logging.method-log.slow-error-ms (" + slowErrorMs
                            + ") must be greater than or equal to slow-warn-ms (" + slowWarnMs + ")");
        }
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public boolean isControllerEnabled() {
        return controllerEnabled;
    }

    public void setControllerEnabled(boolean controllerEnabled) {
        this.controllerEnabled = controllerEnabled;
    }

    public MethodLogLevel getControllerLevel() {
        return controllerLevel;
    }

    public void setControllerLevel(MethodLogLevel controllerLevel) {
        this.controllerLevel = controllerLevel;
    }

    public MethodLogLevel getMethodLevel() {
        return methodLevel;
    }

    public void setMethodLevel(MethodLogLevel methodLevel) {
        this.methodLevel = methodLevel;
    }

    public boolean isLogArgs() {
        return logArgs;
    }

    public void setLogArgs(boolean logArgs) {
        this.logArgs = logArgs;
    }

    public boolean isLogResult() {
        return logResult;
    }

    public void setLogResult(boolean logResult) {
        this.logResult = logResult;
    }

    public int getMaxArgBytes() {
        return maxArgBytes;
    }

    public void setMaxArgBytes(int maxArgBytes) {
        this.maxArgBytes = maxArgBytes;
    }

    public int getMaxResultBytes() {
        return maxResultBytes;
    }

    public void setMaxResultBytes(int maxResultBytes) {
        this.maxResultBytes = maxResultBytes;
    }

    public long getSlowWarnMs() {
        return slowWarnMs;
    }

    public void setSlowWarnMs(long slowWarnMs) {
        this.slowWarnMs = slowWarnMs;
    }

    public long getSlowErrorMs() {
        return slowErrorMs;
    }

    public void setSlowErrorMs(long slowErrorMs) {
        this.slowErrorMs = slowErrorMs;
    }

    /** 配置层允许的方法日志默认级别枚举（不含 {@code INHERIT}，绑定阶段即杜绝非法配置值）。 */
    public enum MethodLogLevel {
        DEBUG,    // 调试级别
        INFO      // 常规信息级别
    }
}
