package cn.seedfire.kit.logging.methodlog;

import java.lang.reflect.Method;

import org.springframework.aop.Advisor;
import org.springframework.aop.config.AopConfigUtils;
import org.springframework.aop.support.DefaultPointcutAdvisor;
import org.springframework.aop.support.StaticMethodMatcherPointcut;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.support.BeanDefinitionRegistry;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.ImportBeanDefinitionRegistrar;
import org.springframework.context.annotation.Role;
import org.springframework.core.Ordered;
import org.springframework.core.env.Environment;
import org.springframework.core.io.ResourceLoader;
import org.springframework.core.type.AnnotationMetadata;

import cn.seedfire.kit.core.security.LogMessageSanitizer;
import cn.seedfire.kit.logging.SeedLoggingAutoConfiguration;

/**
 * 轻量方法与接口日志切面自动装配（零 AspectJ 依赖、默认关闭）。
 *
 * <p>设计要点：
 * <ul>
 *   <li>通过 {@link AopConfigUtils#registerAutoProxyCreatorIfNecessary(BeanDefinitionRegistry)} 启用原生 Spring AOP，
 *       严禁调用 {@code forceAutoProxyCreatorToUseClassProxying} 劫持宿主代理策略；</li>
 *   <li>装配类与 {@link Advisor} 均标注 {@link BeanDefinition#ROLE_INFRASTRUCTURE}，仅通过 {@link Binder} 单一路径
 *       绑定并校验 {@link SeedMethodLogProperties}，通过 {@link ObjectProvider} 延迟解析 {@link LogMessageSanitizer}，
 *       避免容器内悬空未校验配置 Bean，也彻底消除 {@code not eligible for auto-proxying} 警告；</li>
 *   <li>当 {@code seed.logging.enabled=false} 时仍可独立开启，缺省自动回退至 {@link LogMessageSanitizer#defaults()}。</li>
 * </ul>
 *
 * @since 0.5.1
 */
@AutoConfiguration(after = SeedLoggingAutoConfiguration.class)
@Role(BeanDefinition.ROLE_INFRASTRUCTURE)
@ConditionalOnProperty(prefix = "seed.logging.method-log", name = "enabled", havingValue = "true")
@Import(SeedMethodLogAutoConfiguration.AutoProxyCreatorRegistrar.class)
public class SeedMethodLogAutoConfiguration {

    /** 方法日志切面默认顺序（位于事务切面外层，确保耗时覆盖事务提交与回滚异常）。 */
    public static final int DEFAULT_ADVISOR_ORDER = Ordered.LOWEST_PRECEDENCE - 100;

    @Bean(name = "seedMethodLogAdvisor")
    @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
    @ConditionalOnMissingBean(name = "seedMethodLogAdvisor")
    public Advisor seedMethodLogAdvisor(
            Environment environment,
            ResourceLoader resourceLoader,
            ObjectProvider<LogMessageSanitizer> sanitizerProvider) {
        SeedMethodLogProperties properties = Binder.get(environment)
                .bind("seed.logging.method-log", SeedMethodLogProperties.class)
                .orElseGet(SeedMethodLogProperties::new);
        properties.validate();

        MethodLogMetadataResolver metadataResolver = new MethodLogMetadataResolver(properties);
        LogPayloadFormatter payloadFormatter = new LogPayloadFormatter(
                () -> sanitizerProvider.getIfAvailable(LogMessageSanitizer::defaults),
                true,
                resourceLoader.getClassLoader());
        SeedMethodLogInterceptor interceptor = new SeedMethodLogInterceptor(
                metadataResolver,
                payloadFormatter,
                properties);

        StaticMethodMatcherPointcut pointcut = new StaticMethodMatcherPointcut() {
            @Override
            public boolean matches(Method method, Class<?> targetClass) {
                return metadataResolver.resolve(method, targetClass).matched();
            }
        };

        DefaultPointcutAdvisor advisor = new DefaultPointcutAdvisor(pointcut, interceptor);
        advisor.setOrder(DEFAULT_ADVISOR_ORDER);
        return advisor;
    }

    /** 仅按需注册基础设施自动代理创建器，不强行覆盖宿主 {@code proxy-target-class} 配置。 */
    static class AutoProxyCreatorRegistrar implements ImportBeanDefinitionRegistrar {

        @Override
        public void registerBeanDefinitions(AnnotationMetadata importingClassMetadata, BeanDefinitionRegistry registry) {
            AopConfigUtils.registerAutoProxyCreatorIfNecessary(registry);
        }
    }
}
