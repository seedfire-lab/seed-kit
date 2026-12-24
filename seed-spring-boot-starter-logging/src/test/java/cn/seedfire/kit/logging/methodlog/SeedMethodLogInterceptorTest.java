package cn.seedfire.kit.logging.methodlog;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.aop.framework.ProxyFactory;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import cn.seedfire.kit.core.api.SeedApiException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@link SeedMethodLogInterceptor} 单元测试（覆盖慢调用分级、异常出口、惰性格式化、嵌套与并发隔离）。
 */
class SeedMethodLogInterceptorTest {

    private Logger targetLogger;
    private Level previousLevel;
    private ListAppender<ILoggingEvent> appender;

    @BeforeEach
    void attachAppender() {
        targetLogger = (Logger) LoggerFactory.getLogger(TargetService.class);
        previousLevel = targetLogger.getLevel();
        targetLogger.setLevel(Level.DEBUG);
        appender = new ListAppender<>();
        appender.start();
        targetLogger.addAppender(appender);
    }

    @AfterEach
    void detachAppender() {
        targetLogger.detachAppender(appender);
        targetLogger.setLevel(previousLevel);
    }

    @Test
    @DisplayName("异常路径记录 outcome=EXCEPTION 与耗时且原样重抛，不重复打印堆栈")
    void exceptionPathLogsOutcomeAndRethrowsOriginal() {
        TargetService proxy = createProxy(new TargetService(), defaultProperties(), System::nanoTime);

        assertThatThrownBy(() -> proxy.failingCall("ord-1"))
                .isInstanceOf(SeedApiException.class)
                .hasMessageContaining("order missing");

        assertThat(appender.list).hasSize(2);
        assertThat(appender.list.get(0).getFormattedMessage())
                .contains("Enter TargetService#failingCall args=orderId=\"ord-1\"");
        ILoggingEvent exitEvent = appender.list.get(1);
        assertThat(exitEvent.getFormattedMessage())
                .contains("Exit TargetService#failingCall outcome=EXCEPTION elapsedMs=")
                .contains("exception=SeedApiException");
        assertThat(exitEvent.getThrowableProxy()).isNull();
    }

    @Test
    @DisplayName("慢调用按 slowWarnMs / slowErrorMs 自动升级日志级别，即使正常级别关闭也能触发慢调用告警")
    void slowCallEscalatesToWarnAndErrorEvenWhenDebugDisabled() {
        // 将 Logger 级别提高到 INFO，@LogMethod 默认 DEBUG 不输出 Enter，但慢调用仍升级为 WARN / ERROR
        targetLogger.setLevel(Level.INFO);
        SeedMethodLogProperties props = defaultProperties();
        props.setSlowWarnMs(100L);
        props.setSlowErrorMs(500L);

        // 模拟单调时钟：第一次调用耗时 150ms（WARN），第二次耗时 600ms（ERROR）
        AtomicLong clockStep = new AtomicLong(0);
        long[] timestamps = new long[]{
                0L, TimeUnit.MILLISECONDS.toNanos(150),
                0L, TimeUnit.MILLISECONDS.toNanos(600)
        };
        TargetService proxy = createProxy(
                new TargetService(),
                props,
                () -> timestamps[(int) clockStep.getAndIncrement()]);

        assertThat(proxy.debugCall("a")).isEqualTo("ok:a");
        assertThat(proxy.debugCall("b")).isEqualTo("ok:b");

        assertThat(appender.list).hasSize(2);
        assertThat(appender.list.get(0).getLevel()).isEqualTo(Level.WARN);
        assertThat(appender.list.get(0).getFormattedMessage())
                .isEqualTo("Exit TargetService#debugCall outcome=OK elapsedMs=150 result=\"ok:a\"");
        assertThat(appender.list.get(1).getLevel()).isEqualTo(Level.ERROR);
        assertThat(appender.list.get(1).getFormattedMessage())
                .isEqualTo("Exit TargetService#debugCall outcome=OK elapsedMs=600 result=\"ok:b\"");
    }

    @Test
    @DisplayName("void 方法省略 result=，logArgs=false / logResult=false 生效")
    void voidAndTogglesOmitFields() {
        TargetService proxy = createProxy(new TargetService(), defaultProperties(), System::nanoTime);
        proxy.voidQuietCall("secret-arg");

        assertThat(appender.list).hasSize(2);
        assertThat(appender.list.get(0).getFormattedMessage()).isEqualTo("Enter TargetService#voidQuietCall");
        assertThat(appender.list.get(1).getFormattedMessage())
                .startsWith("Exit TargetService#voidQuietCall outcome=OK elapsedMs=")
                .doesNotContain("result=");
    }

    @Test
    @DisplayName("嵌套调用与多线程并发调用下耗时与载荷完全隔离不串扰")
    void nestedAndConcurrentCallsStayIsolated() throws Exception {
        TargetService target = new TargetService();
        TargetService proxy = createProxy(target, defaultProperties(), System::nanoTime);
        target.selfProxy = proxy;

        // 嵌套调用：outer 通过代理调用 inner
        assertThat(proxy.outerCall("nest")).isEqualTo("outer(inner:nest)");
        List<String> nestedMessages = appender.list.stream()
                .map(ILoggingEvent::getFormattedMessage)
                .toList();
        assertThat(nestedMessages).hasSize(4);
        assertThat(nestedMessages.get(0)).contains("Enter TargetService#outerCall args=tag=\"nest\"");
        assertThat(nestedMessages.get(1)).contains("Enter TargetService#innerCall args=tag=\"nest\"");
        assertThat(nestedMessages.get(2)).contains("Exit TargetService#innerCall outcome=OK").contains("result=\"inner:nest\"");
        assertThat(nestedMessages.get(3)).contains("Exit TargetService#outerCall outcome=OK").contains("result=\"outer(inner:nest)\"");

        // 多线程并发调用隔离
        appender.list.clear();
        ExecutorService executor = Executors.newFixedThreadPool(8);
        try {
            List<Callable<String>> tasks = new ArrayList<>();
            for (int i = 0; i < 40; i++) {
                String tag = "req-" + i;
                tasks.add(() -> proxy.debugCall(tag));
            }
            List<Future<String>> futures = executor.invokeAll(tasks);
            for (int i = 0; i < 40; i++) {
                assertThat(futures.get(i).get()).isEqualTo("ok:req-" + i);
            }
        } finally {
            executor.shutdownNow();
        }
        assertThat(appender.list).hasSize(80);
    }

    @Test
    @DisplayName("日志格式化阶段抛 LinkageError 时安全降级并原样返回业务结果，绝不阻断业务")
    void degradesGracefullyOnLinkageErrorDuringFormatting() {
        SeedMethodLogProperties props = defaultProperties();
        MethodLogMetadataResolver resolver = new MethodLogMetadataResolver(props);
        LogPayloadFormatter throwingSanitizerFormatter = new LogPayloadFormatter(
                () -> {
                    throw new NoClassDefFoundError("simulated missing optional dependency");
                },
                false);
        SeedMethodLogInterceptor interceptor = new SeedMethodLogInterceptor(resolver, throwingSanitizerFormatter, props);
        ProxyFactory factory = new ProxyFactory(new TargetService());
        factory.setProxyTargetClass(true);
        factory.addAdvice(interceptor);
        TargetService proxy = (TargetService) factory.getProxy();

        assertThat(proxy.debugCall("safe")).isEqualTo("ok:safe");
        assertThat(appender.list).anySatisfy(event -> {
            assertThat(event.getLevel()).isEqualTo(Level.WARN);
            assertThat(event.getFormattedMessage()).contains("NoClassDefFoundError");
        });
    }

    private static SeedMethodLogProperties defaultProperties() {
        SeedMethodLogProperties props = new SeedMethodLogProperties();
        props.setEnabled(true);
        return props;
    }

    private static TargetService createProxy(
            TargetService target,
            SeedMethodLogProperties props,
            java.util.function.LongSupplier nanoClock) {
        MethodLogMetadataResolver resolver = new MethodLogMetadataResolver(props);
        SeedMethodLogInterceptor interceptor = new SeedMethodLogInterceptor(
                resolver,
                new LogPayloadFormatter(),
                props,
                nanoClock);
        ProxyFactory factory = new ProxyFactory(target);
        factory.setProxyTargetClass(true);
        factory.addAdvice(interceptor);
        return (TargetService) factory.getProxy();
    }

    static class TargetService {

        TargetService selfProxy;

        @LogMethod
        public String debugCall(String tag) {
            return "ok:" + tag;
        }

        @LogMethod(level = LogMethod.Level.INFO)
        public String failingCall(String orderId) {
            throw SeedApiException.notFound("order missing: " + orderId);
        }

        @LogMethod(level = LogMethod.Level.INFO, logArgs = LogMethod.TriState.FALSE, logResult = LogMethod.TriState.FALSE)
        public void voidQuietCall(String sensitive) {
            // no-op
        }

        @LogMethod(level = LogMethod.Level.INFO)
        public String outerCall(String tag) {
            return "outer(" + selfProxy.innerCall(tag) + ")";
        }

        @LogMethod(level = LogMethod.Level.DEBUG)
        public String innerCall(String tag) {
            return "inner:" + tag;
        }
    }
}
