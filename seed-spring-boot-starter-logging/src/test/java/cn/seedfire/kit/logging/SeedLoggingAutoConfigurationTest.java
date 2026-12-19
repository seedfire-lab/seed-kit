package cn.seedfire.kit.logging;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.task.TaskExecutionAutoConfiguration;
import org.springframework.boot.autoconfigure.task.TaskSchedulingAutoConfiguration;
import org.springframework.boot.task.SimpleAsyncTaskSchedulerCustomizer;
import org.springframework.boot.task.ThreadPoolTaskSchedulerCustomizer;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.task.TaskDecorator;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.scheduling.concurrent.ThreadPoolTaskScheduler;

import cn.seedfire.kit.core.security.LogMessageSanitizer;
import cn.seedfire.kit.core.trace.TraceIds;

class SeedLoggingAutoConfigurationTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(
                    SeedLoggingAutoConfiguration.class,
                    TaskExecutionAutoConfiguration.class,
                    TaskSchedulingAutoConfiguration.class));

    @AfterEach
    void cleanupMdc() {
        MDC.clear();
    }

    @Test
    void registersSingleTaskDecoratorAndSchedulerCustomizersByDefault() {
        contextRunner.run(context -> {
            assertThat(context).hasSingleBean(LogMessageSanitizer.class);
            assertThat(context).hasSingleBean(TaskDecorator.class);
            assertThat(context.getBean(TaskDecorator.class)).isInstanceOf(MdcTaskDecorator.class);
            assertThat(context).hasSingleBean(ThreadPoolTaskSchedulerCustomizer.class);
            assertThat(context).hasSingleBean(SimpleAsyncTaskSchedulerCustomizer.class);
        });
    }

    @Test
    void disablesAutoConfigurationWhenPropertyIsFalse() {
        contextRunner
                .withPropertyValues("seed.logging.enabled=false")
                .run(context -> {
                    assertThat(context).doesNotHaveBean(LogMessageSanitizer.class);
                    assertThat(context).doesNotHaveBean(MdcTaskDecorator.class);
                    assertThat(context).doesNotHaveBean(ThreadPoolTaskSchedulerCustomizer.class);
                });
    }

    @Test
    void disablesScheduledTraceCustomizersIndependently() {
        contextRunner
                .withPropertyValues("seed.logging.scheduled-trace-enabled=false")
                .run(context -> {
                    assertThat(context).hasSingleBean(LogMessageSanitizer.class);
                    assertThat(context).hasSingleBean(TaskDecorator.class);
                    assertThat(context).doesNotHaveBean(ThreadPoolTaskSchedulerCustomizer.class);
                    assertThat(context).doesNotHaveBean(SimpleAsyncTaskSchedulerCustomizer.class);
                });
    }

    @Test
    void mdcTaskDecoratorPropagatesParentContextAndRestoresWorkerContext() {
        MdcTaskDecorator decorator = new MdcTaskDecorator();

        MDC.put(TraceIds.MDC_TRACE_ID, "trace-parent-123");
        MDC.put("routeCode", "pay-v1");
        AtomicReference<String> seenTrace = new AtomicReference<>();
        AtomicReference<String> seenRoute = new AtomicReference<>();

        Runnable decorated = decorator.decorate(() -> {
            seenTrace.set(MDC.get(TraceIds.MDC_TRACE_ID));
            seenRoute.set(MDC.get("routeCode"));
        });

        // 模拟工作线程原有其他 MDC 上下文
        MDC.clear();
        MDC.put(TraceIds.MDC_TRACE_ID, "worker-old-trace");
        decorated.run();

        assertThat(seenTrace.get()).isEqualTo("trace-parent-123");
        assertThat(seenRoute.get()).isEqualTo("pay-v1");
        // 执行结束后精准恢复工作线程旧上下文，不串号
        assertThat(MDC.get(TraceIds.MDC_TRACE_ID)).isEqualTo("worker-old-trace");
        assertThat(MDC.get("routeCode")).isNull();
    }

    @Test
    void scheduledTraceTaskDecoratorGeneratesTraceIdAndCleansUpWithoutClearingUnrelatedMdc() {
        ScheduledTraceTaskDecorator decorator = new ScheduledTraceTaskDecorator();
        MDC.put("unrelatedKey", "keep-me");

        AtomicReference<String> generatedTrace = new AtomicReference<>();
        Runnable decorated = decorator.decorate(() -> {
            generatedTrace.set(MDC.get(TraceIds.MDC_TRACE_ID));
            assertThat(MDC.get("unrelatedKey")).isEqualTo("keep-me");
        });

        decorated.run();

        assertThat(generatedTrace.get()).isNotBlank();
        assertThat(TraceIds.isValid(generatedTrace.get())).isTrue();
        // 精准移除 traceId，保留其他 MDC 键
        assertThat(MDC.get(TraceIds.MDC_TRACE_ID)).isNull();
        assertThat(MDC.get("unrelatedKey")).isEqualTo("keep-me");
    }

    @Test
    void schedulerCustomizersApplyScheduledTraceDecoratorToPlatformAndAsyncSchedulers() throws Exception {
        SeedLoggingAutoConfiguration config = new SeedLoggingAutoConfiguration();

        ThreadPoolTaskScheduler threadPoolScheduler = new ThreadPoolTaskScheduler();
        threadPoolScheduler.setPoolSize(1);
        config.seedThreadPoolTaskSchedulerCustomizer().customize(threadPoolScheduler);
        threadPoolScheduler.initialize();
        try {
            AtomicReference<String> captured = new AtomicReference<>();
            threadPoolScheduler.submit(() -> captured.set(MDC.get(TraceIds.MDC_TRACE_ID))).get();
            assertThat(captured.get()).isNotBlank();
            assertThat(TraceIds.isValid(captured.get())).isTrue();
        } finally {
            threadPoolScheduler.shutdown();
        }

        org.springframework.scheduling.concurrent.SimpleAsyncTaskScheduler asyncScheduler =
                new org.springframework.scheduling.concurrent.SimpleAsyncTaskScheduler();
        config.seedSimpleAsyncTaskSchedulerCustomizer().customize(asyncScheduler);
        try {
            AtomicReference<String> capturedAsync = new AtomicReference<>();
            asyncScheduler.submit(() -> capturedAsync.set(MDC.get(TraceIds.MDC_TRACE_ID))).get();
            assertThat(capturedAsync.get()).isNotBlank();
            assertThat(TraceIds.isValid(capturedAsync.get())).isTrue();
        } finally {
            asyncScheduler.close();
        }
    }

    @Test
    void environmentPostProcessorSwitchesFormatByProfileWithoutOverridingExplicitConfig() {
        SeedLoggingEnvironmentPostProcessor processor = new SeedLoggingEnvironmentPostProcessor();

        MockEnvironment prodEnv = new MockEnvironment();
        prodEnv.setActiveProfiles("prod");
        processor.postProcessEnvironment(prodEnv, new SpringApplication());
        assertThat(prodEnv.getProperty("logging.structured.format.console"))
                .isEqualTo(SeedJsonLogFormatter.class.getName());

        MockEnvironment devEnv = new MockEnvironment();
        devEnv.setActiveProfiles("dev");
        processor.postProcessEnvironment(devEnv, new SpringApplication());
        assertThat(devEnv.getProperty("logging.structured.format.console")).isNull();
        assertThat(devEnv.getProperty("logging.pattern.console"))
                .isEqualTo(SeedLoggingEnvironmentPostProcessor.DEFAULT_CONSOLE_PATTERN);

        // 用户显式配置优先级高于默认 PropertySource
        MockEnvironment customEnv = new MockEnvironment()
                .withProperty("logging.structured.format.console", "ecs");
        customEnv.setActiveProfiles("prod");
        processor.postProcessEnvironment(customEnv, new SpringApplication());
        assertThat(customEnv.getProperty("logging.structured.format.console")).isEqualTo("ecs");
    }
}
