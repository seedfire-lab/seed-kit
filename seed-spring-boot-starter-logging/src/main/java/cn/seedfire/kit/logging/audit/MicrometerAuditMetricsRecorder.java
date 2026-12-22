package cn.seedfire.kit.logging.audit;

import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.function.IntSupplier;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;

/**
 * 基于 Micrometer 的异步审计指标记录器（仅在 {@code micrometer-core} 位于类路径时按条件加载）。
 *
 * <p>暴露指标：
 * <ul>
 *   <li>{@code seed.audit.published}（Counter）：成功入队总数；</li>
 *   <li>{@code seed.audit.flushed}（Counter）：成功下沉至 {@code AuditLogSink} 总数；</li>
 *   <li>{@code seed.audit.dropped}（Counter，Tag {@code reason}）：降级丢弃总数（按 {@code reason} 缓存 Counter 实例）；</li>
 *   <li>{@code seed.audit.queue.size}（Gauge）：当前有界队列积压深度。</li>
 * </ul>
 */
public final class MicrometerAuditMetricsRecorder implements AuditMetricsRecorder {

    public static final String METRIC_PUBLISHED = "seed.audit.published";
    public static final String METRIC_FLUSHED = "seed.audit.flushed";
    public static final String METRIC_DROPPED = "seed.audit.dropped";
    public static final String METRIC_QUEUE_SIZE = "seed.audit.queue.size";

    private final MeterRegistry registry;
    private final Counter publishedCounter;
    private final Counter flushedCounter;
    private final ConcurrentMap<String, Counter> droppedCounters = new ConcurrentHashMap<>();

    public MicrometerAuditMetricsRecorder(MeterRegistry registry) {
        this.registry = Objects.requireNonNull(registry, "registry must not be null");
        this.publishedCounter = Counter.builder(METRIC_PUBLISHED)
                .description("Total number of audit events accepted into the bounded async queue")
                .register(registry);
        this.flushedCounter = Counter.builder(METRIC_FLUSHED)
                .description("Total number of audit events successfully flushed to AuditLogSink")
                .register(registry);
    }

    @Override
    public void recordPublished() {
        this.publishedCounter.increment();
    }

    @Override
    public void recordFlushed(int count) {
        if (count > 0) {
            this.flushedCounter.increment(count);
        }
    }

    @Override
    public void recordDropped(String reason, int count) {
        if (count > 0) {
            String tag = (reason == null || reason.isBlank()) ? "unknown" : reason;
            Counter counter = this.droppedCounters.computeIfAbsent(tag, key ->
                    Counter.builder(METRIC_DROPPED)
                            .description("Total number of dropped audit events by reason")
                            .tag("reason", key)
                            .register(this.registry));
            counter.increment(count);
        }
    }

    @Override
    public void bindQueueSizeGauge(IntSupplier queueSizeSupplier) {
        Objects.requireNonNull(queueSizeSupplier, "queueSizeSupplier must not be null");
        Gauge.builder(METRIC_QUEUE_SIZE, queueSizeSupplier, IntSupplier::getAsInt)
                .description("Current number of buffered events in the async audit queue")
                .register(this.registry);
    }
}
