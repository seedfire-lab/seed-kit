package cn.seedfire.kit.logging.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.SmartLifecycle;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import cn.seedfire.kit.core.audit.AuditEvent;
import cn.seedfire.kit.core.audit.AuditLogSink;
import cn.seedfire.kit.core.security.LogMessageSanitizer;
import cn.seedfire.kit.core.trace.TraceIds;
import cn.seedfire.kit.logging.SeedLoggingAutoConfiguration;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;

class AsyncAuditLogDispatcherTest {

    enum AuditResult {
        OK
    }

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(
                    SeedLoggingAutoConfiguration.class,
                    SeedAuditAutoConfiguration.class));

    @AfterEach
    void cleanupMdc() {
        MDC.clear();
    }

    @Test
    void batchesBySizeAndLingerEnrichesContextAndSanitizesPreservingNonStringTypes() throws Exception {
        List<List<AuditEvent>> receivedBatches = new CopyOnWriteArrayList<>();
        CountDownLatch batchLatch = new CountDownLatch(1);
        AuditLogSink sink = batch -> {
            receivedBatches.add(batch);
            batchLatch.countDown();
        };

        SeedAuditProperties props = new SeedAuditProperties();
        props.setQueueCapacity(64);
        props.setBatchSize(3);
        props.setFlushInterval(Duration.ofMillis(200));
        props.setShutdownDrainTimeout(Duration.ofSeconds(2));

        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        AsyncAuditLogDispatcher dispatcher = new AsyncAuditLogDispatcher(
                sink, props, "seednotify-backend", LogMessageSanitizer.defaults(),
                new MicrometerAuditMetricsRecorder(registry));

        // Publish before start() should buffer cleanly
        Instant ts = Instant.ofEpochSecond(1_700_000_000L);
        UUID uuid = UUID.randomUUID();
        MDC.put(TraceIds.MDC_TRACE_ID, "trace-audit-001");
        assertThat(dispatcher.publish(AuditEvent.builder("CONFIG_UPDATE")
                .actor("admin")
                .putPayload("password", "PlainSecret123")
                .putPayload("token", 8848)
                .putPayload("note", "contact 13800138000 " + "x".repeat(600))
                .putPayload("count", 42)
                .putPayload("enabled", true)
                .putPayload("at", ts)
                .putPayload("reqId", uuid)
                .putPayload("outcome", AuditResult.OK)
                .build())).isTrue();

        dispatcher.start();
        assertThat(dispatcher.publish(AuditEvent.builder("CONFIG_UPDATE").build())).isTrue();
        assertThat(dispatcher.publish(AuditEvent.builder("CONFIG_UPDATE").build())).isTrue();

        assertThat(batchLatch.await(2, TimeUnit.SECONDS)).isTrue();
        assertThat(receivedBatches).hasSize(1);
        assertThat(receivedBatches.get(0)).hasSize(3);

        AuditEvent first = receivedBatches.get(0).get(0);
        assertThat(first.traceId()).isEqualTo("trace-audit-001");
        assertThat(first.service()).isEqualTo("seednotify-backend");
        assertThat(first.payload().get("password")).isEqualTo("***");
        assertThat(first.payload().get("token")).isEqualTo("***");
        assertThat(first.payload().get("note").toString()).doesNotContain("13800138000");
        assertThat(first.payload().get("note").toString().getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(AsyncAuditLogDispatcher.MAX_PAYLOAD_STRING_BYTES);
        // Non-string scalars keep original types
        assertThat(first.payload().get("count")).isInstanceOf(Integer.class).isEqualTo(42);
        assertThat(first.payload().get("enabled")).isInstanceOf(Boolean.class).isEqualTo(true);
        assertThat(first.payload().get("at")).isEqualTo(ts);
        assertThat(first.payload().get("reqId")).isEqualTo(uuid);
        assertThat(first.payload().get("outcome")).isEqualTo(AuditResult.OK);

        // sanitizePayload=false disables masking but MUST still enforce 512B UTF-8 truncation
        SeedAuditProperties noSanitizeProps = new SeedAuditProperties();
        noSanitizeProps.setQueueCapacity(64);
        noSanitizeProps.setBatchSize(1);
        noSanitizeProps.setFlushInterval(Duration.ofMillis(50));
        noSanitizeProps.setSanitizePayload(false);
        CountDownLatch noSanitizeLatch = new CountDownLatch(1);
        List<AuditEvent> noSanitizeEvents = new CopyOnWriteArrayList<>();
        AsyncAuditLogDispatcher noSanitizeDispatcher = new AsyncAuditLogDispatcher(
                batch -> {
                    noSanitizeEvents.addAll(batch);
                    noSanitizeLatch.countDown();
                }, noSanitizeProps, "seedpay-backend", LogMessageSanitizer.defaults(), AuditMetricsRecorder.NOOP);
        noSanitizeDispatcher.start();
        try {
            noSanitizeDispatcher.publish(AuditEvent.builder("RAW_OP")
                    .putPayload("password", "keep-when-disabled")
                    .putPayload("longText", "y".repeat(700))
                    .build());
            assertThat(noSanitizeLatch.await(2, TimeUnit.SECONDS)).isTrue();
            assertThat(noSanitizeEvents.get(0).payload().get("password")).isEqualTo("keep-when-disabled");
            assertThat(noSanitizeEvents.get(0).payload().get("longText").toString().getBytes(StandardCharsets.UTF_8).length)
                    .isEqualTo(AsyncAuditLogDispatcher.MAX_PAYLOAD_STRING_BYTES);
        } finally {
            noSanitizeDispatcher.stop();
        }

        // Linger test: publish 2 (< batchSize=3), must flush together in 1 batch within flushInterval
        CountDownLatch lingerLatch = new CountDownLatch(1);
        List<List<AuditEvent>> lingerBatches = new CopyOnWriteArrayList<>();
        AsyncAuditLogDispatcher lingerDispatcher = new AsyncAuditLogDispatcher(
                batch -> {
                    lingerBatches.add(batch);
                    lingerLatch.countDown();
                }, props, "seedpay-backend", LogMessageSanitizer.defaults(), AuditMetricsRecorder.NOOP);
        lingerDispatcher.start();
        try {
            lingerDispatcher.publish(AuditEvent.builder("LINGER_1").build());
            lingerDispatcher.publish(AuditEvent.builder("LINGER_2").build());
            assertThat(lingerLatch.await(2, TimeUnit.SECONDS)).isTrue();
            assertThat(lingerBatches).hasSize(1);
            assertThat(lingerBatches.get(0)).hasSize(2);
        } finally {
            lingerDispatcher.stop();
        }

        // Verify Micrometer metrics recorded
        assertThat(registry.counter(MicrometerAuditMetricsRecorder.METRIC_PUBLISHED).count()).isEqualTo(3.0);
        assertThat(registry.counter(MicrometerAuditMetricsRecorder.METRIC_FLUSHED).count()).isEqualTo(3.0);
        assertThat(registry.find(MicrometerAuditMetricsRecorder.METRIC_QUEUE_SIZE).gauge()).isNotNull();

        AtomicBoolean callbackRan = new AtomicBoolean(false);
        dispatcher.stop(() -> callbackRan.set(true));
        assertThat(callbackRan.get()).isTrue();
        assertThat(dispatcher.isRunning()).isFalse();
        // Post-stop publish must return false and record shutting_down
        assertThat(dispatcher.publish(AuditEvent.builder("AFTER_STOP").build())).isFalse();
        assertThat(registry.counter(MicrometerAuditMetricsRecorder.METRIC_DROPPED, "reason", "shutting_down").count())
                .isEqualTo(1.0);
    }

    @Test
    void dropsWithoutLeakingPayloadWhenQueueFullAndRecoversFromSinkErrors() throws Exception {
        Logger dispatcherLogger = (Logger) LoggerFactory.getLogger(AsyncAuditLogDispatcher.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        dispatcherLogger.addAppender(appender);

        CountDownLatch sinkStarted = new CountDownLatch(1);
        CountDownLatch releaseSink = new CountDownLatch(1);
        CountDownLatch secondBatchDone = new CountDownLatch(1);
        AtomicInteger callCount = new AtomicInteger(0);
        List<AuditEvent> succeeded = new CopyOnWriteArrayList<>();

        AuditLogSink flakySink = batch -> {
            int call = callCount.incrementAndGet();
            if (call == 1) {
                sinkStarted.countDown();
                releaseSink.await(5, TimeUnit.SECONDS);
                throw new RuntimeException("DB connection temporarily lost");
            }
            succeeded.addAll(batch);
            secondBatchDone.countDown();
        };

        SeedAuditProperties props = new SeedAuditProperties();
        props.setQueueCapacity(64);
        props.setBatchSize(4);
        props.setFlushInterval(Duration.ofMillis(50));
        props.setShutdownDrainTimeout(Duration.ofSeconds(2));

        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        AsyncAuditLogDispatcher dispatcher = new AsyncAuditLogDispatcher(
                flakySink, props, "seedops-core", LogMessageSanitizer.defaults(),
                new MicrometerAuditMetricsRecorder(registry));
        dispatcher.start();

        try {
            // Trigger first batch and wait until worker is blocked inside flakySink
            for (int i = 0; i < 4; i++) {
                dispatcher.publish(AuditEvent.builder("FIRST_BATCH").build());
            }
            assertThat(sinkStarted.await(2, TimeUnit.SECONDS)).isTrue();

            // Fill queue to capacity (64), then overflow with an event containing raw sensitive payload
            int dropped = 0;
            String rawSecretMarker = "ULTRA_SECRET_DO_NOT_LOG_9999";
            for (int i = 0; i < 70; i++) {
                boolean ok = dispatcher.publish(AuditEvent.builder("OVERFLOW_OP")
                        .actor("tester")
                        .putPayload("secret", rawSecretMarker)
                        .build());
                if (!ok) {
                    dropped++;
                }
            }
            assertThat(dropped).isGreaterThan(0);
            assertThat(registry.counter(MicrometerAuditMetricsRecorder.METRIC_DROPPED, "reason", "queue_full").count())
                    .isEqualTo(dropped);

            // Assert queue_full ERROR fallback log is rate-limited (1..2 logs if 1s boundary crossed on slow CI) and NEVER leaks payload
            List<ILoggingEvent> queueFullLogs = appender.list.stream()
                    .filter(e -> e.getLevel() == Level.ERROR
                            && e.getFormattedMessage().contains("queue_full"))
                    .toList();
            assertThat(queueFullLogs.size()).isBetween(1, 2);
            for (ILoggingEvent logEvent : queueFullLogs) {
                assertThat(logEvent.getFormattedMessage()).doesNotContain(rawSecretMarker);
                assertThat(logEvent.getKeyValuePairs())
                        .anySatisfy(kv -> {
                            assertThat(kv.key).isEqualTo("auditFallback");
                            assertThat(kv.value).isEqualTo(Boolean.TRUE);
                        });
                assertThat(logEvent.getKeyValuePairs())
                        .noneSatisfy(kv -> assertThat(String.valueOf(kv.value)).contains(rawSecretMarker));
            }

            // Unblock first batch (which throws -> sink_error), worker must stay alive and flush remaining events
            releaseSink.countDown();
            assertThat(secondBatchDone.await(2, TimeUnit.SECONDS)).isTrue();
            dispatcher.stop();

            assertThat(registry.counter(MicrometerAuditMetricsRecorder.METRIC_DROPPED, "reason", "sink_error").count())
                    .isEqualTo(4.0);
            assertThat(succeeded).isNotEmpty();
        } finally {
            releaseSink.countDown();
            dispatcher.stop();
            dispatcherLogger.detachAppender(appender);
        }
    }

    @Test
    void enforcesLifecyclePhaseHandlesShutdownTimeoutAndConcurrentPublishStopWithoutLostCounts() throws Exception {
        // 1. Phase must be strictly below Spring Boot 4.2 WebServerStartStopLifecycle (DEFAULT_PHASE - 2048)
        assertThat(AsyncAuditLogDispatcher.LIFECYCLE_PHASE)
                .isLessThan(SmartLifecycle.DEFAULT_PHASE - 2048);

        // 2. Shutdown timeout logs shutdown_timeout and counts remaining queued events
        CountDownLatch stuckEntered = new CountDownLatch(1);
        CountDownLatch releaseStuck = new CountDownLatch(1);
        SeedAuditProperties timeoutProps = new SeedAuditProperties();
        timeoutProps.setQueueCapacity(64);
        timeoutProps.setBatchSize(2);
        timeoutProps.setFlushInterval(Duration.ofMillis(50));
        timeoutProps.setShutdownDrainTimeout(Duration.ofMillis(120));

        SimpleMeterRegistry timeoutRegistry = new SimpleMeterRegistry();
        AsyncAuditLogDispatcher stuckDispatcher = new AsyncAuditLogDispatcher(
                batch -> {
                    stuckEntered.countDown();
                    releaseStuck.await(5, TimeUnit.SECONDS);
                },
                timeoutProps, "seedfin-backend", LogMessageSanitizer.defaults(),
                new MicrometerAuditMetricsRecorder(timeoutRegistry));
        stuckDispatcher.start();
        try {
            stuckDispatcher.publish(AuditEvent.builder("STUCK_1").build());
            stuckDispatcher.publish(AuditEvent.builder("STUCK_2").build());
            assertThat(stuckEntered.await(2, TimeUnit.SECONDS)).isTrue();
            for (int i = 0; i < 10; i++) {
                stuckDispatcher.publish(AuditEvent.builder("LEFTOVER_" + i).build());
            }
            // Concurrent double stop() must be idempotent and NOT double-report shutdown_timeout
            ExecutorService stopPool = Executors.newFixedThreadPool(2);
            CountDownLatch stopReady = new CountDownLatch(2);
            var f1 = stopPool.submit(() -> {
                stopReady.countDown();
                stuckDispatcher.stop();
            });
            var f2 = stopPool.submit(() -> {
                stopReady.countDown();
                stuckDispatcher.stop();
            });
            assertThat(stopReady.await(2, TimeUnit.SECONDS)).isTrue();
            f1.get(3, TimeUnit.SECONDS);
            f2.get(3, TimeUnit.SECONDS);
            stopPool.shutdownNow();
            assertThat(timeoutRegistry.counter(MicrometerAuditMetricsRecorder.METRIC_DROPPED,
                    "reason", "shutdown_timeout").count()).isEqualTo(10.0);
        } finally {
            releaseStuck.countDown();
        }

        // 2b. stop() called BEFORE start() drains buffered events and counts them as shutting_down
        SimpleMeterRegistry preStartRegistry = new SimpleMeterRegistry();
        AsyncAuditLogDispatcher preStartDispatcher = new AsyncAuditLogDispatcher(
                batch -> {}, timeoutProps, "seedfin-backend", LogMessageSanitizer.defaults(),
                new MicrometerAuditMetricsRecorder(preStartRegistry));
        assertThat(preStartDispatcher.publish(AuditEvent.builder("PRE_1").build())).isTrue();
        assertThat(preStartDispatcher.publish(AuditEvent.builder("PRE_2").build())).isTrue();
        preStartDispatcher.stop();
        assertThat(preStartDispatcher.queueSize()).isZero();
        assertThat(preStartRegistry.counter(MicrometerAuditMetricsRecorder.METRIC_DROPPED,
                "reason", "shutting_down").count()).isEqualTo(2.0);

        // 2c. Fatal Error in sink marks dispatcher draining and accounts dropped events
        CountDownLatch fatalSinkEntered = new CountDownLatch(1);
        SimpleMeterRegistry fatalRegistry = new SimpleMeterRegistry();
        AsyncAuditLogDispatcher fatalDispatcher = new AsyncAuditLogDispatcher(
                batch -> {
                    fatalSinkEntered.countDown();
                    throw new AssertionError("Simulated fatal JVM Error");
                }, timeoutProps, "seedfin-backend", LogMessageSanitizer.defaults(),
                new MicrometerAuditMetricsRecorder(fatalRegistry));
        fatalDispatcher.start();
        fatalDispatcher.publish(AuditEvent.builder("FATAL_1").build());
        fatalDispatcher.publish(AuditEvent.builder("FATAL_2").build());
        assertThat(fatalSinkEntered.await(2, TimeUnit.SECONDS)).isTrue();
        // Wait briefly for worker thread to exit after fatal error
        long waitDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
        while (fatalDispatcher.isRunning() && System.nanoTime() < waitDeadline) {
            Thread.sleep(10);
        }
        assertThat(fatalDispatcher.isRunning()).isFalse();
        assertThat(fatalDispatcher.publish(AuditEvent.builder("AFTER_FATAL").build())).isFalse();
        assertThat(fatalRegistry.counter(MicrometerAuditMetricsRecorder.METRIC_DROPPED,
                "reason", "sink_error").count()).isGreaterThanOrEqualTo(1.0);

        // 3. Deterministic concurrent publish + mid-flight stop stress test: wait for active consumption before stop()
        SeedAuditProperties stressProps = new SeedAuditProperties();
        stressProps.setQueueCapacity(512);
        stressProps.setBatchSize(16);
        stressProps.setFlushInterval(Duration.ofMillis(50));
        stressProps.setShutdownDrainTimeout(Duration.ofSeconds(3));

        AtomicInteger flushedCount = new AtomicInteger(0);
        CountDownLatch activeConsumptionLatch = new CountDownLatch(1);
        SimpleMeterRegistry stressRegistry = new SimpleMeterRegistry();
        AsyncAuditLogDispatcher stressDispatcher = new AsyncAuditLogDispatcher(
                batch -> {
                    flushedCount.addAndGet(batch.size());
                    activeConsumptionLatch.countDown();
                },
                stressProps, "seedpay-backend", LogMessageSanitizer.defaults(),
                new MicrometerAuditMetricsRecorder(stressRegistry));
        stressDispatcher.start();

        int threads = 4;
        int perThread = 150;
        AtomicInteger accepted = new AtomicInteger(0);
        AtomicInteger rejected = new AtomicInteger(0);
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch done = new CountDownLatch(threads);
        for (int t = 0; t < threads; t++) {
            final int workerId = t;
            pool.submit(() -> {
                try {
                    for (int i = 0; i < perThread; i++) {
                        boolean ok = stressDispatcher.publish(AuditEvent.builder("STRESS_" + workerId + "_" + i).build());
                        if (ok) {
                            accepted.incrementAndGet();
                        } else {
                            rejected.incrementAndGet();
                        }
                        if (i % 10 == 0) {
                            Thread.yield();
                        }
                    }
                } finally {
                    done.countDown();
                }
            });
        }
        // Wait until worker has actually flushed at least one batch mid-flight before triggering stop()
        assertThat(activeConsumptionLatch.await(2, TimeUnit.SECONDS)).isTrue();
        stressDispatcher.stop();
        assertThat(done.await(5, TimeUnit.SECONDS)).isTrue();
        pool.shutdownNow();

        double totalDropped = stressRegistry.find(MicrometerAuditMetricsRecorder.METRIC_DROPPED).counters()
                .stream().mapToDouble(c -> c.count()).sum();
        assertThat(accepted.get()).isGreaterThan(0);
        assertThat(accepted.get() + rejected.get()).isEqualTo(threads * perThread);
        assertThat(flushedCount.get()).isEqualTo(accepted.get());
        assertThat((int) totalDropped).isEqualTo(rejected.get());
        assertThat(stressDispatcher.queueSize()).isZero();
    }

    @Test
    void autoConfigurationActivatesOnlyWithSinkIsolatesMicrometerAndValidatesProperties() {
        // 1. No AuditLogSink bean -> dispatcher NOT created
        contextRunner.run(ctx -> assertThat(ctx).doesNotHaveBean(AsyncAuditLogDispatcher.class));

        // 2. With AuditLogSink + MeterRegistry -> creates dispatcher + MicrometerAuditMetricsRecorder
        contextRunner
                .withBean(AuditLogSink.class, () -> batch -> {})
                .withBean(MeterRegistry.class, SimpleMeterRegistry::new)
                .withPropertyValues("spring.application.name=seednotify-backend")
                .run(ctx -> {
                    assertThat(ctx).hasSingleBean(AsyncAuditLogDispatcher.class);
                    assertThat(ctx).hasSingleBean(MicrometerAuditMetricsRecorder.class);
                });

        // 3. seed.logging.enabled=false still allows audit auto-configuration independently
        contextRunner
                .withBean(AuditLogSink.class, () -> batch -> {})
                .withPropertyValues(
                        "seed.logging.enabled=false",
                        "spring.application.name=standalone-audit-app")
                .run(ctx -> {
                    assertThat(ctx).doesNotHaveBean(LogMessageSanitizer.class);
                    assertThat(ctx).hasSingleBean(AsyncAuditLogDispatcher.class);
                });

        // 4. Without Micrometer on classpath -> starts cleanly with NOOP recorder
        contextRunner
                .withClassLoader(new FilteredClassLoader("io.micrometer"))
                .withBean(AuditLogSink.class, () -> batch -> {})
                .run(ctx -> {
                    assertThat(ctx).hasSingleBean(AsyncAuditLogDispatcher.class);
                    assertThat(ctx).doesNotHaveBean(AuditMetricsRecorder.class);
                });

        // 5. Invalid properties (batch-size > queue-capacity) fail fast at startup
        contextRunner
                .withBean(AuditLogSink.class, () -> batch -> {})
                .withPropertyValues(
                        "seed.logging.audit.queue-capacity=64",
                        "seed.logging.audit.batch-size=128")
                .run(ctx -> assertThat(ctx).hasFailed());

        // Direct property validation bounds checks
        SeedAuditProperties badCap = new SeedAuditProperties();
        badCap.setQueueCapacity(32);
        assertThatThrownBy(badCap::validate).isInstanceOf(IllegalArgumentException.class);

        SeedAuditProperties badFlush = new SeedAuditProperties();
        badFlush.setFlushInterval(Duration.ofMillis(10));
        assertThatThrownBy(badFlush::validate).isInstanceOf(IllegalArgumentException.class);

        SeedAuditProperties badDrain = new SeedAuditProperties();
        badDrain.setShutdownDrainTimeout(Duration.ofSeconds(120));
        assertThatThrownBy(badDrain::validate).isInstanceOf(IllegalArgumentException.class);
    }
}
