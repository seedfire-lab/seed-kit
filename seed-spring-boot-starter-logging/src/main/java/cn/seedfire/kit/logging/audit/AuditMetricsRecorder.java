package cn.seedfire.kit.logging.audit;

import java.util.function.IntSupplier;

/**
 * 异步审计调度器可观测指标策略接口（零 Micrometer 强依赖）。
 *
 * <p>当项目类路径中存在 {@code io.micrometer.core.instrument.MeterRegistry} 且容器中存在对应 Bean 时，
 * 由 {@link MicrometerAuditMetricsRecorder} 自动接管；否则默认回落至 {@link #NOOP}。
 */
public interface AuditMetricsRecorder {

    /** 队列满载丢弃原因标识（与日志 {@code auditDropReason} 及指标 Tag 保持一致）。 */
    String REASON_QUEUE_FULL = "queue_full";

    /** 下游 {@code AuditLogSink} 写入异常丢弃原因标识。 */
    String REASON_SINK_ERROR = "sink_error";

    /** 调度器停机阶段拒绝新事件的原因标识。 */
    String REASON_SHUTTING_DOWN = "shutting_down";

    /** 优雅停机排空超时残余丢弃原因标识。 */
    String REASON_SHUTDOWN_TIMEOUT = "shutdown_timeout";

    /** 默认空实现（零开销）。 */
    AuditMetricsRecorder NOOP = new AuditMetricsRecorder() {
        @Override
        public void recordPublished() {
        }

        @Override
        public void recordFlushed(int count) {
        }

        @Override
        public void recordDropped(String reason, int count) {
        }

        @Override
        public void bindQueueSizeGauge(IntSupplier queueSizeSupplier) {
        }
    };

    /** 记录成功入队 1 条审计事件。 */
    void recordPublished();

    /** 记录成功批量刷盘 {@code count} 条审计事件。 */
    void recordFlushed(int count);

    /** 记录按 {@code reason} 降级丢弃 {@code count} 条审计事件。 */
    void recordDropped(String reason, int count);

    /** 绑定实时队列深度观测指标。 */
    void bindQueueSizeGauge(IntSupplier queueSizeSupplier);
}
