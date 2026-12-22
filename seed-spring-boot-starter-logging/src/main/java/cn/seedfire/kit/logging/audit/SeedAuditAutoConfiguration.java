package cn.seedfire.kit.logging.audit;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

import cn.seedfire.kit.core.audit.AuditLogSink;
import cn.seedfire.kit.core.security.LogMessageSanitizer;
import cn.seedfire.kit.logging.SeedLoggingAutoConfiguration;
import io.micrometer.core.instrument.MeterRegistry;

/**
 * 旁路有界异步审计队列自动装配。
 *
 * <p>严格在 {@link SeedLoggingAutoConfiguration} 之后求值，且仅当容器中存在业务实现的 {@link AuditLogSink} Bean 时按需激活
 * （业务常规 {@code @Configuration} / {@code @Component} 声明的 Sink 天然可见；若 Sink 由第三方 {@code @AutoConfiguration}
 * 提供，须确保该自动装配位于本类之前）；若 {@code seed.logging.enabled=false} 但审计开关仍开启，
 * 自动回退使用 {@link LogMessageSanitizer#defaults()} 与 {@code spring.application.name}，不强制依赖日志主配置开启；
 * Micrometer 指标通过内嵌条件配置物理隔离。
 */
@AutoConfiguration(after = SeedLoggingAutoConfiguration.class)
@ConditionalOnBean(AuditLogSink.class)
@EnableConfigurationProperties(SeedAuditProperties.class)
@ConditionalOnProperty(prefix = "seed.logging.audit", name = "enabled", havingValue = "true", matchIfMissing = true)
public class SeedAuditAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public AsyncAuditLogDispatcher seedAsyncAuditLogDispatcher(
            AuditLogSink sink,
            SeedAuditProperties properties,
            ObjectProvider<LogMessageSanitizer> sanitizerProvider,
            ObjectProvider<AuditMetricsRecorder> metricsRecorderProvider,
            Environment environment) {
        String serviceName = resolveServiceName(environment);
        LogMessageSanitizer sanitizer = sanitizerProvider.getIfAvailable(LogMessageSanitizer::defaults);
        AuditMetricsRecorder metrics = metricsRecorderProvider.getIfAvailable(() -> AuditMetricsRecorder.NOOP);
        return new AsyncAuditLogDispatcher(sink, properties, serviceName, sanitizer, metrics);
    }

    private static String resolveServiceName(Environment environment) {
        if (environment == null) {
            return "unknown-service";
        }
        String configured = environment.getProperty("seed.logging.service");
        if (configured != null && !configured.isBlank()) {
            return configured.strip();
        }
        String appName = environment.getProperty("spring.application.name");
        if (appName != null && !appName.isBlank()) {
            return appName.strip();
        }
        return "unknown-service";
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(MeterRegistry.class)
    static class MicrometerAuditMetricsConfiguration {

        @Bean
        @ConditionalOnBean(MeterRegistry.class)
        @ConditionalOnMissingBean(AuditMetricsRecorder.class)
        AuditMetricsRecorder seedMicrometerAuditMetricsRecorder(MeterRegistry registry) {
            return new MicrometerAuditMetricsRecorder(registry);
        }
    }
}
