package cn.seedfire.kit.web.response;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.web.servlet.DispatcherServlet;

/**
 * Servlet 统一响应增强自动装配。
 *
 * <p>{@link SeedWebResponseProperties} 通过 {@link EnableConfigurationProperties} 注册以提供配置元数据与
 * IDE 自动补全，实际开关生效由 {@link ConditionalOnProperty} 在装配期控制。
 */
@AutoConfiguration(after = WebMvcAutoConfiguration.class)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass(DispatcherServlet.class)
@EnableConfigurationProperties(SeedWebResponseProperties.class)
@ConditionalOnProperty(prefix = "seed.web.response", name = "enrich-enabled", havingValue = "true", matchIfMissing = true)
public class SeedWebResponseAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public SeedResponseBodyAdvice seedResponseBodyAdvice() {
        return new SeedResponseBodyAdvice();
    }
}
