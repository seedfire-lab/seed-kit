package cn.seedfire.kit.web.exception;

import java.util.LinkedHashMap;
import java.util.Map;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.ConstraintViolationException;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.DispatcherServlet;

/**
 * Servlet（Spring MVC）通用全局异常处理自动装配。
 *
 * <p>同时注册最高优先级的 {@link SeedApiExceptionHandler}（专责 {@link cn.seedfire.kit.core.api.SeedApiException}，
 * 避免被业务高优先级 Advice 的 {@code cause} 链遍历误劫持）与最低优先级的兜底异常处理器
 * {@link SeedWebExceptionHandler}，并通过条件装配的内嵌配置按需提供 {@link ConstraintViolationExtractor}，
 * 确保未引入 Bean Validation 的项目零报错启动。
 */
@AutoConfiguration(after = WebMvcAutoConfiguration.class)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass(DispatcherServlet.class)
@EnableConfigurationProperties(SeedWebExceptionProperties.class)
@ConditionalOnProperty(prefix = "seed.web.exception", name = "enabled", havingValue = "true", matchIfMissing = true)
public class SeedWebExceptionAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public SeedApiErrorRenderer seedApiErrorRenderer(SeedWebExceptionProperties properties) {
        return new SeedApiErrorRenderer(properties);
    }

    @Bean
    @ConditionalOnMissingBean
    public SeedApiExceptionHandler seedApiExceptionHandler(SeedApiErrorRenderer errorRenderer) {
        return new SeedApiExceptionHandler(errorRenderer);
    }

    @Bean
    @ConditionalOnMissingBean
    public SeedWebExceptionHandler seedWebExceptionHandler(
            SeedWebExceptionProperties properties,
            SeedApiErrorRenderer errorRenderer,
            ObjectProvider<ConstraintViolationExtractor> constraintViolationExtractorProvider) {
        return new SeedWebExceptionHandler(properties, errorRenderer, constraintViolationExtractorProvider);
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(ConstraintViolationException.class)
    static class BeanValidationExceptionConfiguration {

        @Bean
        @ConditionalOnMissingBean
        ConstraintViolationExtractor seedConstraintViolationExtractor() {
            return ex -> {
                if (!(ex instanceof ConstraintViolationException cve)) {
                    return null;
                }
                Map<String, String> errors = new LinkedHashMap<>();
                for (ConstraintViolation<?> violation : cve.getConstraintViolations()) {
                    String path = violation.getPropertyPath() == null ? "param" : violation.getPropertyPath().toString();
                    int lastDot = path.lastIndexOf('.');
                    String key = (lastDot >= 0 && lastDot < path.length() - 1) ? path.substring(lastDot + 1) : path;
                    String msg = violation.getMessage() == null ? "Validation failed" : violation.getMessage();
                    errors.putIfAbsent(key, msg);
                }
                return errors;
            };
        }
    }
}
