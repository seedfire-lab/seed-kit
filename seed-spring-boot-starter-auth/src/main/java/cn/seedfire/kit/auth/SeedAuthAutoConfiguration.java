package cn.seedfire.kit.auth;

import java.lang.reflect.Method;
import java.time.Clock;
import java.util.List;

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
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.ImportBeanDefinitionRegistrar;
import org.springframework.context.annotation.Role;
import org.springframework.core.Ordered;
import org.springframework.core.env.Environment;
import org.springframework.core.type.AnnotationMetadata;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import cn.seedfire.kit.auth.SeedAuthProperties.AuthMode;
import cn.seedfire.kit.auth.internal.JwksKeyCache;
import cn.seedfire.kit.auth.internal.RequiresPermissionInterceptor;
import cn.seedfire.kit.auth.internal.SeedAdminPermissionClient;
import cn.seedfire.kit.auth.internal.SeedAuthErrorWriter;
import cn.seedfire.kit.auth.internal.SeedAuthFilter;
import cn.seedfire.kit.auth.internal.SeedPrincipalArgumentResolver;
import cn.seedfire.kit.auth.internal.TrustDomainPathGuard;
import cn.seedfire.kit.core.security.SecretValue;
import cn.seedfire.kit.web.exception.SeedApiErrorRenderer;
import cn.seedfire.kit.web.exception.SeedWebExceptionAutoConfiguration;
import cn.seedfire.kit.web.trace.SeedWebTraceAutoConfiguration;
import cn.seedfire.kit.web.trace.SeedWebTraceProperties;
import tools.jackson.databind.json.JsonMapper;

/**
 * 星火生态轻量 Servlet 认证与信任域接入自动装配。
 *
 * <p>装配顺序与设计要点：
 * <ul>
 *   <li>严格排在 {@link SeedWebTraceAutoConfiguration} 与 {@link SeedWebExceptionAutoConfiguration} 之后；</li>
 *   <li>{@link SeedAuthFilter} 顺序动态取 {@code seedWebTraceProperties.getFilterOrder() + 5}（默认 {@code HIGHEST_PRECEDENCE + 15}），
 *       稳定排在 {@code TraceIdFilter}（{@code +10}）之后、业务签名过滤器（{@code +20}）之前；</li>
 *   <li>{@link RequiresPermission} 切面基于零 AspectJ 原生 Spring AOP（{@code ROLE_INFRASTRUCTURE}），
 *       顺序 {@link #PERMISSION_ADVISOR_ORDER}（{@code LOWEST_PRECEDENCE - 200}），排在 {@code @LogMethod} / {@code @Locked} / {@code @Transactional} 之前；</li>
 *   <li>启动期严格 fail-fast：校验 {@code seed.auth.*} 配置、{@code prod/production} 禁 {@code DEV_MOCK}、
 *       {@code STANDALONE} 必含 {@link StandalonePrincipalResolver}、关闭远程拉取必含自定义 {@link AdminPermissionProvider}。</li>
 * </ul>
 *
 * @since 0.5.3
 */
@AutoConfiguration(after = { SeedWebTraceAutoConfiguration.class, SeedWebExceptionAutoConfiguration.class })
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@EnableConfigurationProperties(SeedAuthProperties.class)
@ConditionalOnProperty(prefix = "seed.auth", name = "enabled", havingValue = "true", matchIfMissing = true)
@Import(SeedAuthAutoConfiguration.AutoProxyCreatorRegistrar.class)
public class SeedAuthAutoConfiguration {

    /** {@link RequiresPermission} 切面默认顺序（排在 {@code @LogMethod}、{@code @Locked}、{@code @Transactional} 之前）。 */
    public static final int PERMISSION_ADVISOR_ORDER = Ordered.LOWEST_PRECEDENCE - 200;

    private static final int DEFAULT_TRACE_FILTER_ORDER = Ordered.HIGHEST_PRECEDENCE + 10;

    @Bean
    @ConditionalOnMissingBean
    public SeedAuthErrorWriter seedAuthErrorWriter(ObjectProvider<SeedApiErrorRenderer> rendererProvider,
                                                   ObjectProvider<JsonMapper> jsonMapperProvider) {
        var renderer = rendererProvider.getIfAvailable(() -> new SeedApiErrorRenderer(null));
        var jsonMapper = jsonMapperProvider.getIfAvailable(() -> JsonMapper.builder().build());
        return new SeedAuthErrorWriter(renderer, jsonMapper);
    }

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "seed.auth", name = "mode", havingValue = "GATEWAY", matchIfMissing = true)
    public JwksKeyCache seedAuthJwksKeyCache(SeedAuthProperties properties,
                                             Environment environment,
                                             ObjectProvider<JsonMapper> jsonMapperProvider,
                                             ObjectProvider<Clock> clockProvider) {
        properties.validate(environment);
        var gateway = properties.getGateway();
        var cache = new JwksKeyCache(
                gateway.getJwksUri(),
                gateway.getJwksCacheTtl(),
                gateway.getJwksRefreshCooldown(),
                jsonMapperProvider.getIfAvailable(() -> JsonMapper.builder().build()),
                clockProvider.getIfAvailable(Clock::systemUTC));
        cache.warmupAsync();
        return cache;
    }

    @Bean
    @ConditionalOnMissingBean(AdminPermissionProvider.class)
    @ConditionalOnProperty(prefix = "seed.auth.admin-permission", name = "enabled", havingValue = "true", matchIfMissing = true)
    public AdminPermissionProvider seedAdminPermissionClient(SeedAuthProperties properties,
                                                             Environment environment,
                                                             ObjectProvider<JsonMapper> jsonMapperProvider,
                                                             ObjectProvider<Clock> clockProvider) {
        properties.validate(environment);
        if (properties.getMode() == AuthMode.DEV_MOCK) {
            return (adminId, sessionId, appCode) -> {
                throw new IllegalStateException("DEV_MOCK mode does not invoke remote AdminPermissionProvider");
            };
        }
        var perm = properties.getAdminPermission();
        return new SeedAdminPermissionClient(
                perm.getBaseUrl(),
                properties.getAppCode(),
                perm.getAppKey(),
                SecretValue.of(perm.getSecretKey()),
                properties.getAdminLoginUrl(),
                perm.getCacheTtl(),
                perm.getCacheMaxSize(),
                perm.getTimeout(),
                jsonMapperProvider.getIfAvailable(() -> JsonMapper.builder().build()),
                clockProvider.getIfAvailable(Clock::systemUTC));
    }

    @Bean
    @ConditionalOnMissingBean
    public SeedAuthFilter seedAuthFilter(SeedAuthProperties properties,
                                         Environment environment,
                                         ObjectProvider<JwksKeyCache> jwksKeyCacheProvider,
                                         ObjectProvider<StandalonePrincipalResolver> standaloneResolverProvider,
                                         ObjectProvider<AdminPermissionProvider> adminPermissionProvider,
                                         SeedAuthErrorWriter errorWriter,
                                         ObjectProvider<SeedWebTraceProperties> tracePropertiesProvider,
                                         ObjectProvider<Clock> clockProvider) {
        properties.validate(environment);

        StandalonePrincipalResolver standaloneResolver = standaloneResolverProvider.getIfAvailable();
        if (properties.getMode() == AuthMode.STANDALONE && standaloneResolver == null) {
            throw new IllegalStateException(
                    "seed.auth.mode=STANDALONE requires a StandalonePrincipalResolver bean in the ApplicationContext");
        }

        AdminPermissionProvider permissionProvider = adminPermissionProvider.getIfAvailable();
        if (properties.getMode() != AuthMode.DEV_MOCK && permissionProvider == null) {
            throw new IllegalStateException(
                    "seed.auth.admin-permission.enabled=false requires a custom AdminPermissionProvider bean");
        }

        JwksKeyCache jwksKeyCache = jwksKeyCacheProvider.getIfAvailable();
        if (properties.getMode() == AuthMode.GATEWAY && jwksKeyCache == null) {
            throw new IllegalStateException("seed.auth.mode=GATEWAY requires JwksKeyCache");
        }

        int traceOrder = tracePropertiesProvider.getIfAvailable() != null
                ? tracePropertiesProvider.getObject().getFilterOrder()
                : DEFAULT_TRACE_FILTER_ORDER;
        return new SeedAuthFilter(
                properties,
                jwksKeyCache,
                standaloneResolver,
                permissionProvider,
                errorWriter,
                clockProvider.getIfAvailable(Clock::systemUTC),
                traceOrder + 5);
    }

    @Bean
    @ConditionalOnMissingBean
    public SeedPrincipalArgumentResolver seedPrincipalArgumentResolver(SeedAuthProperties properties) {
        return new SeedPrincipalArgumentResolver(properties);
    }

    @Bean
    public WebMvcConfigurer seedAuthWebMvcConfigurer(SeedPrincipalArgumentResolver argumentResolver) {
        return new WebMvcConfigurer() {
            @Override
            public void addArgumentResolvers(List<HandlerMethodArgumentResolver> resolvers) {
                resolvers.add(argumentResolver);
            }
        };
    }

    @Bean
    @ConditionalOnMissingBean
    public TrustDomainPathGuard seedTrustDomainPathGuard(ApplicationContext applicationContext,
                                                         SeedAuthProperties properties,
                                                         Environment environment) {
        properties.validate(environment);
        return new TrustDomainPathGuard(applicationContext, properties);
    }

    @Bean(name = "seedRequiresPermissionAdvisor")
    @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
    @ConditionalOnMissingBean(name = "seedRequiresPermissionAdvisor")
    public static Advisor seedRequiresPermissionAdvisor(Environment environment) {
        var properties = Binder.get(environment)
                .bind("seed.auth", SeedAuthProperties.class)
                .orElseGet(SeedAuthProperties::new);
        var interceptor = new RequiresPermissionInterceptor(properties.getAdminLoginUrl());
        StaticMethodMatcherPointcut pointcut = new StaticMethodMatcherPointcut() {
            @Override
            public boolean matches(Method method, Class<?> targetClass) {
                return interceptor.matches(method, targetClass);
            }
        };
        var advisor = new DefaultPointcutAdvisor(pointcut, interceptor);
        advisor.setOrder(PERMISSION_ADVISOR_ORDER);
        return advisor;
    }

    /** 按需注册基础设施自动代理创建器，不强行覆盖宿主 {@code proxy-target-class} 配置。 */
    static class AutoProxyCreatorRegistrar implements ImportBeanDefinitionRegistrar {

        @Override
        public void registerBeanDefinitions(AnnotationMetadata importingClassMetadata, BeanDefinitionRegistry registry) {
            AopConfigUtils.registerAutoProxyCreatorIfNecessary(registry);
        }
    }
}
