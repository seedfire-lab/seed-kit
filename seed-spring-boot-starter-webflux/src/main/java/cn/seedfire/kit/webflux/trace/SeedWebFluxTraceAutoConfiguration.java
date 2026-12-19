package cn.seedfire.kit.webflux.trace;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

import cn.seedfire.kit.core.trace.TraceIds;
import io.micrometer.context.ContextRegistry;
import reactor.core.publisher.Hooks;

/**
 * WebFlux（响应式）全链路 {@code X-Trace-Id} 自动装配。
 *
 * <p>启动时自动向 Micrometer {@link ContextRegistry} 注册 {@code traceId} 与 {@code spanId} 的
 * {@link MdcTraceThreadLocalAccessor}，并默认开启 {@link Hooks#enableAutomaticContextPropagation()}，
 * 确保 Netty / Reactor 线程切换全程不丢 SLF4J MDC。
 */
@AutoConfiguration
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.REACTIVE)
@EnableConfigurationProperties(SeedWebFluxTraceProperties.class)
@ConditionalOnProperty(prefix = "seed.webflux.trace", name = "enabled", havingValue = "true", matchIfMissing = true)
public class SeedWebFluxTraceAutoConfiguration {

    public SeedWebFluxTraceAutoConfiguration(SeedWebFluxTraceProperties properties) {
        ContextRegistry registry = ContextRegistry.getInstance();
        registry.registerThreadLocalAccessor(new MdcTraceThreadLocalAccessor(TraceIds.MDC_TRACE_ID));
        registry.registerThreadLocalAccessor(new MdcTraceThreadLocalAccessor(TraceIds.MDC_SPAN_ID));
        if (properties.isEnableAutomaticContextPropagation()) {
            Hooks.enableAutomaticContextPropagation();
        }
    }

    @Bean
    @ConditionalOnMissingBean
    public TraceIdWebFilter seedTraceIdWebFilter(SeedWebFluxTraceProperties properties) {
        return new TraceIdWebFilter(
                properties.getHeaderName(),
                properties.isWriteResponseHeader(),
                properties.getFilterOrder());
    }

    @Bean
    @ConditionalOnMissingBean
    public TraceIdExchangeFilterFunction seedTraceIdExchangeFilterFunction(SeedWebFluxTraceProperties properties) {
        return new TraceIdExchangeFilterFunction(properties.getHeaderName());
    }
}
