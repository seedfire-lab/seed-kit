package cn.seedfire.kit.redis;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.data.redis.core.StringRedisTemplate;

import cn.seedfire.kit.redis.lock.DistributedLock;

/**
 * SeedKit 无状态 Redis 治理组件自动装配。
 *
 * <p>严格声明在 Spring Boot 4.2 的 {@link DataRedisAutoConfiguration} 之后求值，确保 {@link StringRedisTemplate}
 * 已就绪；在 {@code @WebMvcTest} 等不含 {@code StringRedisTemplate} 的切片测试环境中自动优雅退让不报错。
 * 当启用且存在 {@code StringRedisTemplate} 时，若未配置合法的 {@code seed.redis.key-prefix} 将在启动期 fail-fast。
 */
@AutoConfiguration(after = DataRedisAutoConfiguration.class)
@ConditionalOnClass(StringRedisTemplate.class)
@ConditionalOnBean(StringRedisTemplate.class)
@EnableConfigurationProperties(SeedRedisProperties.class)
@ConditionalOnProperty(prefix = "seed.redis", name = "enabled", havingValue = "true", matchIfMissing = true)
public class SeedRedisAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public SeedRedisKeyPrefix seedRedisKeyPrefix(SeedRedisProperties properties) {
        String configured = properties.getKeyPrefix();
        if (configured == null || configured.isBlank()) {
            throw new IllegalStateException(
                    "seed.redis.key-prefix must be configured (e.g. 'seednotify:') when seed.redis.enabled=true");
        }
        try {
            return SeedRedisKeyPrefix.of(configured);
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException(ex.getMessage(), ex);
        }
    }

    @Bean
    @ConditionalOnMissingBean
    public DistributedLock distributedLock(StringRedisTemplate redisTemplate,
                                           SeedRedisKeyPrefix keyPrefix) {
        return new DistributedLock(redisTemplate, keyPrefix);
    }

    @Bean
    @ConditionalOnMissingBean
    public SeedReplayStore seedReplayStore(StringRedisTemplate redisTemplate,
                                           SeedRedisKeyPrefix keyPrefix) {
        return new SeedReplayStore(redisTemplate, keyPrefix);
    }

    @Bean
    @ConditionalOnMissingBean
    public SeedIdempotencyStore seedIdempotencyStore(StringRedisTemplate redisTemplate,
                                                     SeedRedisKeyPrefix keyPrefix) {
        return new SeedIdempotencyStore(redisTemplate, keyPrefix);
    }

    @Bean
    @ConditionalOnMissingBean
    public SeedSlidingWindowRateLimiter seedSlidingWindowRateLimiter(StringRedisTemplate redisTemplate,
                                                                     SeedRedisKeyPrefix keyPrefix) {
        return new SeedSlidingWindowRateLimiter(redisTemplate, keyPrefix);
    }
}
