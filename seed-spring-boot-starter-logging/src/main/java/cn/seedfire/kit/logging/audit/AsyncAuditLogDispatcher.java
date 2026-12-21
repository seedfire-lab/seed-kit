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
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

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
 *   <li><b>默认非阻塞、并发计数严格守恒</b>：{@link #publish(AuditEvent)} 在读写锁的读锁内完成状态检查与
 *       {@code ArrayBlockingQueue.offer}，{@link #stop()} 在写锁内切换停机标志并唤醒后台线程，
 *       彻底消除停机瞬间的并发竞态，保证 {@code published == flushed + dropped} 严格守恒；</li>
 *   <li><b>后台单守护线程有界 Linger 攒批与脱敏左移</b>：工作线程（{@code seed-audit-dispatcher}，守护线程）串行攒批，
 *       首条到达后最多等待 {@code flushInterval} 或凑满 {@code batchSize} 或进入停机即刷盘；
 *       刷盘前始终对字符串 {@code payload} 施加 {@value #MAX_PAYLOAD_STRING_BYTES} 字节安全截断（与脱敏开关解耦），
 *       开启 {@code sanitizePayload} 时按配置的脱敏掩码（默认 {@code ***}）掩码敏感键、调用
 *       {@link LogMessageSanitizer#sanitizeAndTruncateUtf8(String, int)} 清洗非敏感字符串，
 *       非敏感 {@code Number}/{@code Boolean}/{@code Instant}/{@code UUID}/{@code Enum} 原样保留类型；</li>
 *   <li><b>At-Most-Once 与限频纯元数据降级</b>：队列满（{@code queue_full}）或停机期拒绝（{@code shutting_down}）时，
 *       指标逐条精确累加，降级 {@code ERROR} 日志按每秒最多 1 条限频采样并附带 {@code suppressedCount} 折叠计数，
 *       且仅输出元数据（附 {@code auditFallback=true}，<b>绝不打印未脱敏 {@code payload}</b>）；
 *       {@link AuditLogSink#writeBatch(List)} 抛 {@link Exception} 时不重试、整批按 {@code batch.size()} 记为 {@code sink_error}；
 *       若遭遇致命 {@link Error} 导致后台线程退出，自动置停机态并排空残留计入 {@code sink_error}，杜绝死队列静默堆积；</li>
 *   <li><b>优雅停机相位避让</b>：{@link #LIFECYCLE_PHASE} 固定为 {@code SmartLifecycle.DEFAULT_PHASE - 3072}，
 *       严格晚于 Spring Boot 4.2 的 {@code WebServerGracefulShutdownLifecycle}（{@code -1024}）、
 *       {@code WebServerStartStopLifecycle}（{@code -2048}）与默认定时/异步执行器（{@code DEFAULT_PHASE}）停止，
 *       并早于 {@code DisposableBean} 销毁数据库连接池。</li>
 * </ul>
 */
public class AsyncAuditLogDispatcher implements SmartLifecycle {

    /**
     * 优雅停机生命周期相位（严格低于 Spring Boot 4.2 Web 容器优雅停机 {@code -1024} 与启停 {@code -2048} 相位）。
     */
    public static final int LIFECYCLE_PHASE = SmartLifecycle.DEFAULT_PHASE - 3072;

    /** 后台线程对字符串 payload 值的最大 UTF-8 截断字节数（无论是否开启脱敏均强制截断）。 */
    public static final int MAX_PAYLOAD_STRING_BYTES = 512;

    private static final long DROP_LOG_MIN_INTERVAL_NANOS = TimeUnit.SECONDS.toNanos(1);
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

    private final ReentrantReadWriteLock stateLock = new ReentrantReadWriteLock();
    private final ReentrantLock signalLock = new ReentrantLock();
    private final Condition wakeCondition = signalLock.newCondition();
    private final AtomicBoolean workerWaiting = new AtomicBoolean(false);
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean draining = new AtomicBoolean(false);
    private final Object lifecycleMonitor = new Object();

    private final AtomicLong lastDropLogNanos = new AtomicLong(Long.MIN_VALUE);
    private final AtomicInteger suppressedDropLogs = new AtomicInteger(0);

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
     * @return {@code true} 表示成功入队；{@code false} 表示因队列满或已进入停机态而降级丢弃
     */
    public boolean publish(AuditEvent event) {
        Objects.requireNonNull(event, "event must not be null");
        AuditEvent enriched = enrichContext(event);

        String dropReason = null;
        this.stateLock.readLock().lock();
        try {
            if (this.draining.get()) {
                dropReason = AuditMetricsRecorder.REASON_SHUTTING_DOWN;
            } else if (!this.queue.offer(enriched)) {
                dropReason = AuditMetricsRecorder.REASON_QUEUE_FULL;
            } else {
                this.metrics.recordPublished();
            }
        } finally {
            this.stateLock.readLock().unlock();
        }

        if (dropReason != null) {
            this.metrics.recordDropped(dropReason, 1);
            logDropMetadataRateLimited(enriched, dropReason);
            return false;
        }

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
            this.stateLock.writeLock().lock();
            try {
                this.draining.set(false);
            } finally {
                this.stateLock.writeLock().unlock();
            }
            this.running.set(true);
            Thread thread = new Thread(this::workerLoop, WORKER_THREAD_NAME);
            thread.setDaemon(true);
            this.workerThread = thread;
            thread.start();
        }
    }

    @Override
    public void stop() {
        synchronized (this.lifecycleMonitor) {
            this.stateLock.writeLock().lock();
            try {
                this.draining.set(true);
            } finally {
                this.stateLock.writeLock().unlock();
            }

            signalWorkerAll();
            Thread threadToJoin = this.workerThread;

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

            // 兜底排空：覆盖 publish 先于 start() 后直接 stop() 等未启动场景的队列残留
            List<AuditEvent> unconsumed = new ArrayList<>();
            this.queue.drainTo(unconsumed);
            if (!unconsumed.isEmpty()) {
                int unconsumedCount = unconsumed.size();
                this.metrics.recordDropped(AuditMetricsRecorder.REASON_SHUTTING_DOWN, unconsumedCount);
                log.atError()
                        .addKeyValue("auditFallback", true)
                        .addKeyValue("auditDropReason", AuditMetricsRecorder.REASON_SHUTTING_DOWN)
                        .addKeyValue("droppedCount", unconsumedCount)
                        .log("Audit dispatcher stopped with {} unconsumed queued events", unconsumedCount);
            }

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
        boolean normalExit = false;
        try {
            while (true) {
                batch.clear();
                AuditEvent first = awaitFirstEvent();
                if (first == null) {
                    normalExit = true;
                    break;
                }
                batch.add(first);
                collectLingerBatch(batch);
                flushBatch(batch);
            }
        } catch (Throwable fatal) {
            // 致命 Error 或未预期异常导致后台线程退出时：切入停机态阻止新事件灌入死队列，并统计当前批次与队列残留
            this.stateLock.writeLock().lock();
            try {
                this.draining.set(true);
            } finally {
                this.stateLock.writeLock().unlock();
            }
            List<AuditEvent> leftover = new ArrayList<>();
            this.queue.drainTo(leftover);
            int totalDropped = batch.size() + leftover.size();
            if (totalDropped > 0) {
                this.metrics.recordDropped(AuditMetricsRecorder.REASON_SINK_ERROR, totalDropped);
            }
            log.atError()
                    .addKeyValue("auditFallback", true)
                    .addKeyValue("auditDropReason", AuditMetricsRecorder.REASON_SINK_ERROR)
                    .addKeyValue("droppedCount", totalDropped)
                    .addKeyValue("fatalWorkerExit", true)
                    .setCause(fatal)
                    .log("Audit dispatcher worker terminated unexpectedly; dropped {} events", totalDropped);
            if (fatal instanceof Error err) {
                throw err;
            }
        } finally {
            if (!normalExit) {
                this.stateLock.writeLock().lock();
                try {
                    this.draining.set(true);
                } finally {
                    this.stateLock.writeLock().unlock();
                }
            }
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
                    // 写锁释放后才可能出现 draining=true，再次 poll 确保无遗漏
                    return this.queue.poll();
                }
                try {
                    this.wakeCondition.await(this.flushIntervalNanos, TimeUnit.NANOSECONDS);
                } catch (InterruptedException ex) {
                    if (this.draining.get()) {
                        return this.queue.poll();
                    }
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
        int batchCount = rawBatch.size();
        boolean flushed = false;
        try {
            List<AuditEvent> processedBatch = processBatchPayloads(rawBatch);
            List<AuditEvent> immutableBatch = Collections.unmodifiableList(processedBatch);
            this.sink.writeBatch(immutableBatch);
            flushed = true;
        } catch (Exception ex) {
            this.metrics.recordDropped(AuditMetricsRecorder.REASON_SINK_ERROR, batchCount);
            log.atError()
                    .addKeyValue("auditFallback", true)
                    .addKeyValue("auditDropReason", AuditMetricsRecorder.REASON_SINK_ERROR)
                    .addKeyValue("droppedCount", batchCount)
                    .setCause(ex)
                    .log("AuditLogSink.writeBatch failed; dropped {} audit events", batchCount);
        }
        if (flushed) {
            try {
                this.metrics.recordFlushed(batchCount);
            } catch (RuntimeException ex) {
                log.warn("Failed to record flushed audit metrics for batch size {}", batchCount, ex);
            }
        }
    }

    private List<AuditEvent> processBatchPayloads(List<AuditEvent> rawBatch) {
        List<AuditEvent> result = new ArrayList<>(rawBatch.size());
        for (AuditEvent event : rawBatch) {
            result.add(processEventPayload(event));
        }
        return result;
    }

    private AuditEvent processEventPayload(AuditEvent event) {
        Map<String, Object> rawPayload = event.payload();
        if (rawPayload.isEmpty()) {
            return event;
        }
        Map<String, Object> processed = new LinkedHashMap<>(rawPayload.size());
        boolean changed = false;
        for (Map.Entry<String, Object> entry : rawPayload.entrySet()) {
            String key = entry.getKey();
            Object value = entry.getValue();
            if (value == null) {
                processed.put(key, null);
                continue;
            }
            if (this.sanitizePayload && this.sensitiveKeys.contains(key.toLowerCase(Locale.ROOT))) {
                processed.put(key, this.mask);
                changed = true;
            } else if (value instanceof String str) {
                String bounded = this.sanitizePayload
                        ? this.sanitizer.sanitizeAndTruncateUtf8(str, MAX_PAYLOAD_STRING_BYTES)
                        : truncateIfExceedsBytes(str, MAX_PAYLOAD_STRING_BYTES);
                if (!bounded.equals(str)) {
                    changed = true;
                }
                processed.put(key, bounded);
            } else {
                // 非敏感 Number / Boolean / Instant / UUID / Enum 原样保留类型
                processed.put(key, value);
            }
        }
        return changed ? event.withPayload(processed) : event;
    }

    private static String truncateIfExceedsBytes(String str, int maxBytes) {
        if (str.length() * 3 <= maxBytes) {
            return str;
        }
        byte[] utf8 = str.getBytes(StandardCharsets.UTF_8);
        return utf8.length <= maxBytes ? str : TextTruncators.truncateUtf8(utf8, maxBytes);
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

    /**
     * 限频输出纯元数据降级日志（每秒最多 1 条，附带 {@code suppressedCount}），
     * 严禁打印未脱敏的 {@code payload}，同时防止高并发满载引发日志风暴反压业务线程。
     */
    private void logDropMetadataRateLimited(AuditEvent event, String reason) {
        long now = System.nanoTime();
        long prev = this.lastDropLogNanos.get();
        if (prev != Long.MIN_VALUE && (now - prev) < DROP_LOG_MIN_INTERVAL_NANOS) {
            this.suppressedDropLogs.incrementAndGet();
            return;
        }
        if (!this.lastDropLogNanos.compareAndSet(prev, now)) {
            this.suppressedDropLogs.incrementAndGet();
            return;
        }
        int suppressed = this.suppressedDropLogs.getAndSet(0);
        log.atError()
                .addKeyValue("auditFallback", true)
                .addKeyValue("auditDropReason", reason)
                .addKeyValue("eventId", event.eventId())
                .addKeyValue("action", event.action())
                .addKeyValue("actor", event.actor() != null ? event.actor() : "")
                .addKeyValue("resource", event.resource() != null ? event.resource() : "")
                .addKeyValue("status", event.status() != null ? event.status() : "")
                .addKeyValue("suppressedCount", suppressed)
                .log("Audit event dropped (reason={}, eventId={}, action={}, suppressed={})",
                        reason, event.eventId(), event.action(), suppressed);
    }
}
