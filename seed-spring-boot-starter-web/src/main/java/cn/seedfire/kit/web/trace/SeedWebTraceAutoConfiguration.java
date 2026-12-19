package cn.seedfire.kit.web.trace;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.restclient.RestClientCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.client.RestClient;

/**
 * Servlet（Spring MVC）全链路 {@code X-Trace-Id} 自动装配。
 */
@AutoConfiguration
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@EnableConfigurationProperties(SeedWebTraceProperties.class)
@ConditionalOnProperty(prefix = "seed.web.trace", name = "enabled", havingValue = "true", matchIfMissing = true)
public class SeedWebTraceAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public TraceIdFilter seedTraceIdFilter(SeedWebTraceProperties properties) {
        return new TraceIdFilter(
                properties.getHeaderName(),
                properties.isWriteResponseHeader(),
                properties.getFilterOrder());
    }

    @Bean
    @ConditionalOnMissingBean
    public TraceIdClientHttpRequestInterceptor seedTraceIdClientHttpRequestInterceptor(
            SeedWebTraceProperties properties) {
        return new TraceIdClientHttpRequestInterceptor(properties.getHeaderName());
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass({ RestClient.class, RestClientCustomizer.class })
    static class RestClientTraceConfiguration {

        @Bean
        public RestClientCustomizer seedTraceIdRestClientCustomizer(
                TraceIdClientHttpRequestInterceptor interceptor) {
            return builder -> builder.requestInterceptor(interceptor);
        }
    }
}
