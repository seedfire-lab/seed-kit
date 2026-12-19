package cn.seedfire.kit.logging;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.task.SimpleAsyncTaskSchedulerCustomizer;
import org.springframework.boot.task.ThreadPoolTaskSchedulerCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.core.task.TaskDecorator;
import org.springframework.scheduling.concurrent.SimpleAsyncTaskScheduler;
import org.springframework.scheduling.concurrent.ThreadPoolTaskScheduler;

import cn.seedfire.kit.core.security.LogMessageSanitizer;

/**
 * SeedKit 统一日志自动装配。
 *
 * <p>默认装配供业务代码注入使用的 {@link LogMessageSanitizer}、异步任务唯一的 {@link TaskDecorator} Bean
 * （{@link MdcTaskDecorator}）以及定时任务调度器的 {@link ScheduledTraceTaskDecorator}（同时覆盖
 * {@link ThreadPoolTaskScheduler} 与虚拟线程 {@link SimpleAsyncTaskScheduler}，不注册第二个
 * {@link TaskDecorator} Bean 以免干扰 Spring Boot {@code TaskExecutionAutoConfiguration} 的
 * {@code getIfUnique()} 注入）。
 *
 * <p><b>注意</b>：JSON 结构化日志输出由 {@link SeedJsonLogFormatter} 在容器初始化前直接读取
 * {@code seed.logging.*} 配置项生效，不受自定义 {@link LogMessageSanitizer} Spring Bean 影响。
 */
@AutoConfiguration
@EnableConfigurationProperties(SeedLoggingProperties.class)
@ConditionalOnProperty(prefix = "seed.logging", name = "enabled", havingValue = "true", matchIfMissing = true)
public class SeedLoggingAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public LogMessageSanitizer seedLogMessageSanitizer(SeedLoggingProperties properties) {
        return SeedLogSanitizerFactory.fromProperties(properties);
    }

    @Bean
    @ConditionalOnMissingBean(TaskDecorator.class)
    public MdcTaskDecorator seedMdcTaskDecorator() {
        return new MdcTaskDecorator();
    }

    @Bean
    @ConditionalOnClass(ThreadPoolTaskScheduler.class)
    @ConditionalOnProperty(prefix = "seed.logging", name = "scheduled-trace-enabled", havingValue = "true", matchIfMissing = true)
    public ThreadPoolTaskSchedulerCustomizer seedThreadPoolTaskSchedulerCustomizer() {
        ScheduledTraceTaskDecorator decorator = new ScheduledTraceTaskDecorator();
        return scheduler -> scheduler.setTaskDecorator(decorator);
    }

    @Bean
    @ConditionalOnClass(SimpleAsyncTaskScheduler.class)
    @ConditionalOnProperty(prefix = "seed.logging", name = "scheduled-trace-enabled", havingValue = "true", matchIfMissing = true)
    public SimpleAsyncTaskSchedulerCustomizer seedSimpleAsyncTaskSchedulerCustomizer() {
        ScheduledTraceTaskDecorator decorator = new ScheduledTraceTaskDecorator();
        return scheduler -> scheduler.setTaskDecorator(decorator);
    }
}
