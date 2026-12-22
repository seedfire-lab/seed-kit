package cn.seedfire.kit.logging.audit;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * 旁路有界异步审计队列配置属性（前缀 {@code seed.logging.audit}）。
 *
 * <p>仅当 Spring 容器中注册了 {@link cn.seedfire.kit.core.audit.AuditLogSink} Bean 时生效，
 * 并在调度器初始化阶段执行全量上下界与 {@code batchSize <= queueCapacity} 校验（fail-fast）。
 */
@ConfigurationProperties(prefix = "seed.logging.audit")
public class SeedAuditProperties {

    /** 有界队列容量允许下界。 */
    public static final int MIN_QUEUE_CAPACITY = 64;

    /** 有界队列容量允许上界。 */
    public static final int MAX_QUEUE_CAPACITY = 65_536;

    /** 单批最大刷盘条数允许下界。 */
    public static final int MIN_BATCH_SIZE = 1;

    /** 单批最大刷盘条数允许上界。 */
    public static final int MAX_BATCH_SIZE = 1_000;

    /** 攒批最大等待时长允许下界。 */
    public static final Duration MIN_FLUSH_INTERVAL = Duration.ofMillis(50);

    /** 攒批最大等待时长允许上界。 */
    public static final Duration MAX_FLUSH_INTERVAL = Duration.ofSeconds(60);

    /** 优雅停机排空等待时长允许下界。 */
    public static final Duration MIN_SHUTDOWN_DRAIN_TIMEOUT = Duration.ofMillis(100);

    /** 优雅停机排空等待时长允许上界。 */
    public static final Duration MAX_SHUTDOWN_DRAIN_TIMEOUT = Duration.ofSeconds(60);

    /** 是否启用有界异步审计调度器（默认 {@code true}，仍需存在 {@code AuditLogSink} Bean）。 */
    private boolean enabled = true;

    /** 有界阻塞队列容量（默认 {@code 4096}，范围 {@code [64, 65536]}）。 */
    private int queueCapacity = 4096;

    /** 单批最大刷盘条数（默认 {@code 100}，范围 {@code [1, 1000]} 且不可大于 {@code queueCapacity}）。 */
    private int batchSize = 100;

    /** 有界 linger 攒批最大等待间隔（默认 {@code 500ms}，范围 {@code [50ms, 60s]}）。 */
    private Duration flushInterval = Duration.ofMillis(500);

    /** 优雅停机最大排空等待时长（默认 {@code 5s}，范围 {@code [100ms, 60s]}）。 */
    private Duration shutdownDrainTimeout = Duration.ofSeconds(5);

    /** 是否在后台线程落库前对 {@code AuditEvent.payload} 自动执行敏感键脱敏与长文本截断（默认 {@code true}）。 */
    private boolean sanitizePayload = true;

    /** 校验所有参数上下界与组合约束（非法抛出 {@link IllegalArgumentException}）。 */
    public void validate() {
        if (this.queueCapacity < MIN_QUEUE_CAPACITY || this.queueCapacity > MAX_QUEUE_CAPACITY) {
            throw new IllegalArgumentException(
                    "seed.logging.audit.queue-capacity must be between "
                            + MIN_QUEUE_CAPACITY + " and " + MAX_QUEUE_CAPACITY + ": " + this.queueCapacity);
        }
        if (this.batchSize < MIN_BATCH_SIZE || this.batchSize > MAX_BATCH_SIZE) {
            throw new IllegalArgumentException(
                    "seed.logging.audit.batch-size must be between "
                            + MIN_BATCH_SIZE + " and " + MAX_BATCH_SIZE + ": " + this.batchSize);
        }
        if (this.batchSize > this.queueCapacity) {
            throw new IllegalArgumentException(
                    "seed.logging.audit.batch-size (" + this.batchSize
                            + ") must not exceed queue-capacity (" + this.queueCapacity + ")");
        }
        validateDuration("seed.logging.audit.flush-interval",
                this.flushInterval, MIN_FLUSH_INTERVAL, MAX_FLUSH_INTERVAL);
        validateDuration("seed.logging.audit.shutdown-drain-timeout",
                this.shutdownDrainTimeout, MIN_SHUTDOWN_DRAIN_TIMEOUT, MAX_SHUTDOWN_DRAIN_TIMEOUT);
    }

    private static void validateDuration(String name, Duration value, Duration min, Duration max) {
        if (value == null || value.compareTo(min) < 0 || value.compareTo(max) > 0) {
            throw new IllegalArgumentException(
                    name + " must be between " + min + " and " + max + ": " + value);
        }
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public int getQueueCapacity() {
        return queueCapacity;
    }

    public void setQueueCapacity(int queueCapacity) {
        this.queueCapacity = queueCapacity;
    }

    public int getBatchSize() {
        return batchSize;
    }

    public void setBatchSize(int batchSize) {
        this.batchSize = batchSize;
    }

    public Duration getFlushInterval() {
        return flushInterval;
    }

    public void setFlushInterval(Duration flushInterval) {
        this.flushInterval = flushInterval;
    }

    public Duration getShutdownDrainTimeout() {
        return shutdownDrainTimeout;
    }

    public void setShutdownDrainTimeout(Duration shutdownDrainTimeout) {
        this.shutdownDrainTimeout = shutdownDrainTimeout;
    }

    public boolean isSanitizePayload() {
        return sanitizePayload;
    }

    public void setSanitizePayload(boolean sanitizePayload) {
        this.sanitizePayload = sanitizePayload;
    }
}
