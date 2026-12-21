package cn.seedfire.kit.logging.audit;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.context.SmartLifecycle;

import cn.seedfire.kit.core.audit.AuditEvent;
import cn.seedfire.kit.core.audit.AuditLogSink;
import cn.seedfire.kit.core.security.LogMessageSanitizer;
import cn.seedfire.kit.core.text.TextTruncators;
import cn.seedfire.kit.core.trace.TraceIds;

/**
 * 旁路审计事件有界异步批量调度器（实现 Spring {@link SmartLifecycle}）。
 *
 * <p><b>核心架构契约</b>：
 * <ul>
 *   <li><b>业务线程零阻塞</b>：{@link #publish(AuditEvent)} 仅在调用线程捕获 MDC {@code traceId} 与默认 {@code service}
 *       并执行非阻塞 {@code ArrayBlockingQueue.offer}，绝不执行正则脱敏或数据库 I/O；</li>
 *   <li><b>后台线程有界 Linger 攒批与脱敏左移</b>：单工作线程（{@code seed-audit-dispatcher}）串行攒批，
 *       首条到达后最多等待 {@code flushInterval} 或凑满 {@code batchSize} 或进入停机即刷盘（有意限制并发度以保护下游连接池）；
 *       刷盘前对敏感键统一掩码为 {@code ***}、对非敏感 {@code String} 脱敏并截断至 512 UTF-8 字节、
 *       非敏感 {@code Number}/{@code Boolean}/{@code Instant}/{@code UUID}/{@code Enum} 原样保留类型；</li>
 *   <li><b>At-Most-Once 与安全降级</b>：队列满（{@code queue_full}）或停机期拒绝（{@code shutting_down}）时，
 *       仅输出元数据 {@code ERROR} 降级日志（附 {@code auditFallback=true}，<b>绝不打印未脱敏 {@code payload}</b>）；
 *       {@link AuditLogSink#writeBatch(List)} 抛异常时不重试，整批按 {@code batch.size()} 记为 {@code sink_error}
 *       （若 Sink 部分写入后抛异常，整批仍计为丢弃），后台线程保持存活继续消费后续批次；</li>
 *   <li><b>优雅停机相位避让</b>：{@link #LIFECYCLE_PHASE} 固定为 {@code SmartLifecycle.DEFAULT_PHASE - 3072}，
 *       严格晚于 Spring Boot 4.2 的 {@code WebServerGracefulShutdownLifecycle}（{@code -1024}）、
 *       {@code WebServerStartStopLifecycle}（{@code -2048}）与默认定时/异步执行器（{@code DEFAULT_PHASE}）停止，
 *       并早于 {@code DisposableBean} 销毁数据库连接池，确保先停流量、再排空审计队列、最后关连接池
 *       （若排空超时后极慢 Sink 仍在执行，可能与随后销毁的 {@code DataSource} 竞争，业务应保证单批耗时远小于停机超时）。</li>
 * </ul>
 */
public class AsyncAuditLogDispatcher implements SmartLifecycle {

    /**
     * 优雅停机生命周期相位（严格低于 Spring Boot 4.2 Web 容器优雅停机 {@code -1024} 与启停 {@code -2048} 相位）。
     */
    public static final int LIFECYCLE_PHASE = SmartLifecycle.DEFAULT_PHASE - 3072;

    /** 后台线程对非敏感字符串 payload 值的最大 UTF-8 截断字节数。 */
    public static final int MAX_PAYLOAD_STRING_BYTES = 512;

    private static final Logger log = LoggerFactory.getLogger(AsyncAuditLogDispatcher.class);
    private static final String WORKER_THREAD_NAME = "seed-audit-dispatcher";

    private final AuditLogSink sink;
    private final ArrayBlockingQueue<AuditEvent> queue;
    private final int batchSize;
    private final long flushIntervalNanos;
    private final Duration shutdownDrainTimeout;
    private final boolean sanitizePayload;
    private final String defaultService;
    private final LogMessageSanitizer sanitizer;
    private final Set<String> sensitiveKeys;
    private final String mask;
    private final AuditMetricsRecorder metrics;

    private final ReentrantLock signalLock = new ReentrantLock();
    private final Condition wakeCondition = signalLock.newCondition();
    private final AtomicBoolean workerWaiting = new AtomicBoolean(false);
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean draining = new AtomicBoolean(false);
    private final Object lifecycleMonitor = new Object();

    private volatile Thread workerThread;

    public AsyncAuditLogDispatcher(AuditLogSink sink,
                                   SeedAuditProperties properties,
                                   String defaultService,
                                   LogMessageSanitizer sanitizer,
                                   AuditMetricsRecorder metrics) {
        this.sink = Objects.requireNonNull(sink, "sink must not be null");
        Objects.requireNonNull(properties, "properties must not be null");
        properties.validate();

        this.queue = new ArrayBlockingQueue<>(properties.getQueueCapacity());
        this.batchSize = properties.getBatchSize();
        this.flushIntervalNanos = properties.getFlushInterval().toNanos();
        this.shutdownDrainTimeout = properties.getShutdownDrainTimeout();
        this.sanitizePayload = properties.isSanitizePayload();
        this.defaultService = (defaultService == null || defaultService.isBlank())
                ? "unknown-service"
                : defaultService.strip();
        this.sanitizer = sanitizer == null ? LogMessageSanitizer.defaults() : sanitizer;
        this.sensitiveKeys = this.sanitizer.structuredSanitizer().sensitiveKeys();
        this.mask = this.sanitizer.structuredSanitizer().mask();
        this.metrics = metrics == null ? AuditMetricsRecorder.NOOP : metrics;
        this.metrics.bindQueueSizeGauge(this.queue::size);
    }

    /**
     * 非阻塞提交旁路审计事件（可在 {@link #start()} 之前调用，待启动后由后台线程消费）。
     *
     * @param event 审计事件（不可为 {@code null}）
     * @return {@code true} 表示成功入队；{@code false} 表示因队列满或正在停机而降级丢弃
     */
    public boolean publish(AuditEvent event) {
        Objects.requireNonNull(event, "event must not be null");
        if (this.draining.get()) {
            this.metrics.recordDropped(AuditMetricsRecorder.REASON_SHUTTING_DOWN, 1);
            logDropMetadataOnly(event, AuditMetricsRecorder.REASON_SHUTTING_DOWN);
            return false;
        }

        AuditEvent enriched = enrichContext(event);
        if (!this.queue.offer(enriched)) {
            this.metrics.recordDropped(AuditMetricsRecorder.REASON_QUEUE_FULL, 1);
            logDropMetadataOnly(enriched, AuditMetricsRecorder.REASON_QUEUE_FULL);
            return false;
        }

        // 并发 stop() 竞态兜底：若刚入队即已完成停机退出且该条仍在队列中，立即移除并按 shutting_down 统计
        if (this.draining.get() && !this.running.get() && this.queue.remove(enriched)) {
            this.metrics.recordDropped(AuditMetricsRecorder.REASON_SHUTTING_DOWN, 1);
            logDropMetadataOnly(enriched, AuditMetricsRecorder.REASON_SHUTTING_DOWN);
            return false;
        }

        this.metrics.recordPublished();
        if (this.workerWaiting.get()) {
            signalWorker();
        }
        return true;
    }

    /** 返回当前有界队列中的待刷盘事件数。 */
    public int queueSize() {
        return this.queue.size();
    }

    @Override
    public void start() {
        synchronized (this.lifecycleMonitor) {
            if (this.running.get()) {
                return;
            }
            this.draining.set(false);
            this.running.set(true);
            Thread thread = new Thread(this::workerLoop, WORKER_THREAD_NAME);
            thread.setDaemon(false);
            this.workerThread = thread;
            thread.start();
        }
    }

    @Override
    public void stop() {
        Thread threadToJoin;
        synchronized (this.lifecycleMonitor) {
            if (!this.running.get()) {
                this.draining.set(true);
                return;
            }
            this.draining.set(true);
            signalWorkerAll();
            threadToJoin = this.workerThread;
        }

        if (threadToJoin != null) {
            long timeoutMillis = Math.max(1L, this.shutdownDrainTimeout.toMillis());
            try {
                threadToJoin.join(timeoutMillis);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
            }

            if (threadToJoin.isAlive()) {
                List<AuditEvent> leftover = new ArrayList<>();
                this.queue.drainTo(leftover);
                int droppedCount = leftover.size();
                if (droppedCount > 0) {
                    this.metrics.recordDropped(AuditMetricsRecorder.REASON_SHUTDOWN_TIMEOUT, droppedCount);
                }
                log.atError()
                        .addKeyValue("auditFallback", true)
                        .addKeyValue("auditDropReason", AuditMetricsRecorder.REASON_SHUTDOWN_TIMEOUT)
                        .addKeyValue("remainingCount", droppedCount)
                        .log("Audit dispatcher shutdown drain timed out after {}ms (remainingQueued={})",
                                timeoutMillis, droppedCount);
                threadToJoin.interrupt();
            }
        }

        synchronized (this.lifecycleMonitor) {
            this.running.set(false);
            this.workerThread = null;
        }
    }

    @Override
    public void stop(Runnable callback) {
        try {
            stop();
        } finally {
            if (callback != null) {
                callback.run();
            }
        }
    }

    @Override
    public boolean isRunning() {
        return this.running.get();
    }

    @Override
    public int getPhase() {
        return LIFECYCLE_PHASE;
    }

    private void workerLoop() {
        List<AuditEvent> batch = new ArrayList<>(this.batchSize);
        try {
            while (true) {
                batch.clear();
                AuditEvent first = awaitFirstEvent();
                if (first == null) {
                    break;
                }
                batch.add(first);
                collectLingerBatch(batch);
                flushBatch(batch);
            }
        } finally {
            this.running.set(false);
        }
    }

    private AuditEvent awaitFirstEvent() {
        AuditEvent first = this.queue.poll();
        if (first != null) {
            return first;
        }
        this.signalLock.lock();
        try {
            while (true) {
                this.workerWaiting.set(true);
                first = this.queue.poll();
                if (first != null) {
                    return first;
                }
                if (this.draining.get()) {
                    return null;
                }
                try {
                    this.wakeCondition.await(this.flushIntervalNanos, TimeUnit.NANOSECONDS);
                } catch (InterruptedException ex) {
                    if (this.draining.get()) {
                        return this.queue.poll();
                    }
                    // 非停机阶段忽略意外中断，保持后台消费者存活
                } finally {
                    this.workerWaiting.set(false);
                }
            }
        } finally {
            this.workerWaiting.set(false);
            this.signalLock.unlock();
        }
    }

    private void collectLingerBatch(List<AuditEvent> batch) {
        this.queue.drainTo(batch, this.batchSize - batch.size());
        if (batch.size() >= this.batchSize || this.draining.get()) {
            return;
        }
        long deadlineNanos = System.nanoTime() + this.flushIntervalNanos;
        this.signalLock.lock();
        try {
            while (batch.size() < this.batchSize && !this.draining.get()) {
                this.workerWaiting.set(true);
                this.queue.drainTo(batch, this.batchSize - batch.size());
                if (batch.size() >= this.batchSize || this.draining.get()) {
                    break;
                }
                long remainingNanos = deadlineNanos - System.nanoTime();
                if (remainingNanos <= 0L) {
                    break;
                }
                try {
                    this.wakeCondition.awaitNanos(remainingNanos);
                } catch (InterruptedException ex) {
                    break;
                } finally {
                    this.workerWaiting.set(false);
                }
            }
        } finally {
            this.workerWaiting.set(false);
            this.signalLock.unlock();
        }
        if (batch.size() < this.batchSize) {
            this.queue.drainTo(batch, this.batchSize - batch.size());
        }
    }

    private void flushBatch(List<AuditEvent> rawBatch) {
        List<AuditEvent> readyBatch = this.sanitizePayload ? sanitizeBatch(rawBatch) : rawBatch;
        List<AuditEvent> immutableBatch = Collections.unmodifiableList(readyBatch);
        try {
            this.sink.writeBatch(immutableBatch);
            this.metrics.recordFlushed(immutableBatch.size());
        } catch (Exception ex) {
            int droppedCount = immutableBatch.size();
            this.metrics.recordDropped(AuditMetricsRecorder.REASON_SINK_ERROR, droppedCount);
            log.atError()
                    .addKeyValue("auditFallback", true)
                    .addKeyValue("auditDropReason", AuditMetricsRecorder.REASON_SINK_ERROR)
                    .addKeyValue("droppedCount", droppedCount)
                    .setCause(ex)
                    .log("AuditLogSink.writeBatch failed; dropped {} audit events", droppedCount);
        }
    }

    private List<AuditEvent> sanitizeBatch(List<AuditEvent> rawBatch) {
        List<AuditEvent> result = new ArrayList<>(rawBatch.size());
        for (AuditEvent event : rawBatch) {
            result.add(sanitizeEvent(event));
        }
        return result;
    }

    private AuditEvent sanitizeEvent(AuditEvent event) {
        Map<String, Object> rawPayload = event.payload();
        if (rawPayload.isEmpty()) {
            return event;
        }
        Map<String, Object> sanitized = new LinkedHashMap<>(rawPayload.size());
        for (Map.Entry<String, Object> entry : rawPayload.entrySet()) {
            String key = entry.getKey();
            Object value = entry.getValue();
            if (value == null) {
                sanitized.put(key, null);
            } else if (this.sensitiveKeys.contains(key.toLowerCase(Locale.ROOT))) {
                sanitized.put(key, this.mask);
            } else if (value instanceof String str) {
                String cleaned = this.sanitizer.sanitizeMessage(str);
                byte[] utf8 = cleaned.getBytes(StandardCharsets.UTF_8);
                if (utf8.length > MAX_PAYLOAD_STRING_BYTES) {
                    cleaned = TextTruncators.truncateUtf8(utf8, MAX_PAYLOAD_STRING_BYTES);
                }
                sanitized.put(key, cleaned);
            } else {
                // 非敏感 Number / Boolean / Instant / UUID / Enum 原样保留类型
                sanitized.put(key, value);
            }
        }
        return event.withPayload(sanitized);
    }

    private AuditEvent enrichContext(AuditEvent event) {
        String traceId = event.traceId();
        String service = event.service();
        boolean needTrace = (traceId == null);
        boolean needService = (service == null);
        if (!needTrace && !needService) {
            return event;
        }
        if (needTrace) {
            traceId = TraceIds.sanitizeOrNull(MDC.get(TraceIds.MDC_TRACE_ID));
        }
        if (needService) {
            service = this.defaultService;
        }
        if (Objects.equals(traceId, event.traceId()) && Objects.equals(service, event.service())) {
            return event;
        }
        return event.withTraceIdAndService(traceId, service);
    }

    private void signalWorker() {
        this.signalLock.lock();
        try {
            this.wakeCondition.signal();
        } finally {
            this.signalLock.unlock();
        }
    }

    private void signalWorkerAll() {
        this.signalLock.lock();
        try {
            this.wakeCondition.signalAll();
        } finally {
            this.signalLock.unlock();
        }
    }

    /** 降级日志严格只输出元数据，严禁打印未脱敏的 {@code payload}。 */
    private static void logDropMetadataOnly(AuditEvent event, String reason) {
        log.atError()
                .addKeyValue("auditFallback", true)
                .addKeyValue("auditDropReason", reason)
                .addKeyValue("eventId", event.eventId())
                .addKeyValue("action", event.action())
                .addKeyValue("actor", event.actor() != null ? event.actor() : "")
                .addKeyValue("resource", event.resource() != null ? event.resource() : "")
                .addKeyValue("status", event.status() != null ? event.status() : "")
                .log("Audit event dropped (reason={}, eventId={}, action={})",
                        reason, event.eventId(), event.action());
    }
}
