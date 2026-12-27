package cn.seedfire.kit.redis.lock;

import java.lang.reflect.Method;

import org.springframework.aop.Advisor;
import org.springframework.aop.config.AopConfigUtils;
import org.springframework.aop.support.DefaultPointcutAdvisor;
import org.springframework.aop.support.StaticMethodMatcherPointcut;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.support.BeanDefinitionRegistry;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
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
import org.springframework.data.redis.core.StringRedisTemplate;

import cn.seedfire.kit.redis.SeedRedisAutoConfiguration;

/**
 * 声明式 {@link Locked} 分布式锁切面自动装配（零 AspectJ 依赖）。
 *
 * <p>设计要点：
 * <ul>
 *   <li>通过 {@link AopConfigUtils#registerAutoProxyCreatorIfNecessary(BeanDefinitionRegistry)} 按需注册原生
 *       Spring AOP 自动代理，不强行覆盖宿主 {@code spring.aop.proxy-target-class} 配置；</li>
 *   <li>默认切面顺序 {@link #DEFAULT_ADVISOR_ORDER}（{@code Ordered.LOWEST_PRECEDENCE - 50}）严格位于
 *       {@code @Transactional}（{@code LOWEST_PRECEDENCE}）外层、{@code @LogMethod}（{@code LOWEST_PRECEDENCE - 100}）内层，
 *       确保事务提交或回滚后再释放锁；</li>
 *   <li>装配类与 {@link Advisor} 均标注 {@link BeanDefinition#ROLE_INFRASTRUCTURE}，通过 {@link Binder} 单一路径绑定校验配置，
 *       通过 {@link ObjectProvider} 延迟解析 {@link DistributedLock}，彻底消除 {@code not eligible for auto-proxying} 警告。</li>
 * </ul>
 *
 * @since 0.5.2
 */
@AutoConfiguration(after = SeedRedisAutoConfiguration.class)
@Role(BeanDefinition.ROLE_INFRASTRUCTURE)
@ConditionalOnClass(StringRedisTemplate.class)
@ConditionalOnBean(DistributedLock.class)
@ConditionalOnProperty(prefix = "seed.redis.lock", name = "enabled", havingValue = "true", matchIfMissing = true)
@Import(SeedDistributedLockAutoConfiguration.AutoProxyCreatorRegistrar.class)
public class SeedDistributedLockAutoConfiguration {

    /** 分布式锁切面默认顺序（位于 {@code @LogMethod} 内层、{@code @Transactional} 外层）。 */
    public static final int DEFAULT_ADVISOR_ORDER = Ordered.LOWEST_PRECEDENCE - 50;

    @Bean(name = "seedDistributedLockAdvisor")
    @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
    @ConditionalOnMissingBean(name = "seedDistributedLockAdvisor")
    public Advisor seedDistributedLockAdvisor(
            Environment environment,
            ResourceLoader resourceLoader,
            ObjectProvider<DistributedLock> lockProvider) {
        SeedDistributedLockProperties properties = Binder.get(environment)
                .bind("seed.redis.lock", SeedDistributedLockProperties.class)
                .orElseGet(SeedDistributedLockProperties::new);
        properties.validate();

        DistributedLockMetadataResolver metadataResolver = new DistributedLockMetadataResolver();
        DistributedLockKeyResolver keyResolver = new DistributedLockKeyResolver(properties.getMaxKeyLength());
        DistributedLockInterceptor interceptor = new DistributedLockInterceptor(
                metadataResolver,
                keyResolver,
                lockProvider,
                properties,
                resourceLoader.getClassLoader());

        StaticMethodMatcherPointcut pointcut = new StaticMethodMatcherPointcut() {
            @Override
            public boolean matches(Method method, Class<?> targetClass) {
                return metadataResolver.resolve(method, targetClass).matched();
            }
        };

        DefaultPointcutAdvisor advisor = new DefaultPointcutAdvisor(pointcut, interceptor);
        advisor.setOrder(properties.getAdvisorOrder());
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
