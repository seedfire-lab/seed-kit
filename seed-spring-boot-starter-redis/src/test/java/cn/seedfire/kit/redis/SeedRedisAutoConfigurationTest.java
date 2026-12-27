package cn.seedfire.kit.redis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.data.redis.core.StringRedisTemplate;

import cn.seedfire.kit.redis.lock.DistributedLock;

class SeedRedisAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SeedRedisAutoConfiguration.class));

    @Test
    void declaresOrderingAfterBoot42DataRedisAutoConfiguration() {
        AutoConfiguration annotation = SeedRedisAutoConfiguration.class.getAnnotation(AutoConfiguration.class);
        assertThat(annotation).isNotNull();
        assertThat(annotation.after()).contains(DataRedisAutoConfiguration.class);
    }

    @Test
    void registersAllGovernanceBeansWhenPrefixAndTemplateArePresent() {
        this.runner
                .withBean(StringRedisTemplate.class, () -> mock(StringRedisTemplate.class))
                .withPropertyValues("seed.redis.key-prefix=seednotify")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasSingleBean(SeedRedisKeyPrefix.class);
                    assertThat(context.getBean(SeedRedisKeyPrefix.class).rawPrefix()).isEqualTo("seednotify:");
                    assertThat(context).hasSingleBean(DistributedLock.class);
                    assertThat(context).hasSingleBean(SeedReplayStore.class);
                    assertThat(context).hasSingleBean(SeedIdempotencyStore.class);
                    assertThat(context).hasSingleBean(SeedSlidingWindowRateLimiter.class);
                });
    }

    @Test
    void registersAfterDataRedisAutoConfigurationEvenWhenListedFirst() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(
                        SeedRedisAutoConfiguration.class,
                        DataRedisAutoConfiguration.class))
                .withPropertyValues("seed.redis.key-prefix=seedpay:")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasSingleBean(StringRedisTemplate.class);
                    assertThat(context).hasSingleBean(SeedRedisKeyPrefix.class);
                    assertThat(context.getBean(SeedRedisKeyPrefix.class).rawPrefix()).isEqualTo("seedpay:");
                    assertThat(context).hasSingleBean(DistributedLock.class);
                    assertThat(context).hasSingleBean(SeedReplayStore.class);
                    assertThat(context).hasSingleBean(SeedIdempotencyStore.class);
                    assertThat(context).hasSingleBean(SeedSlidingWindowRateLimiter.class);
                });
    }

    @Test
    void failsFastWhenKeyPrefixIsMissing() {
        this.runner
                .withBean(StringRedisTemplate.class, () -> mock(StringRedisTemplate.class))
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(IllegalStateException.class)
                            .hasRootCauseMessage(
                                    "seed.redis.key-prefix must be configured (e.g. 'seednotify:') when seed.redis.enabled=true");
                });
    }

    @Test
    void failsFastWhenKeyPrefixIsBlank() {
        this.runner
                .withBean(StringRedisTemplate.class, () -> mock(StringRedisTemplate.class))
                .withPropertyValues("seed.redis.key-prefix=   ")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(IllegalStateException.class);
                });
    }

    @Test
    void failsFastWhenKeyPrefixIsInvalid() {
        this.runner
                .withBean(StringRedisTemplate.class, () -> mock(StringRedisTemplate.class))
                .withPropertyValues("seed.redis.key-prefix=Invalid:Prefix")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(IllegalArgumentException.class);
                });
    }

    @Test
    void backsOffGracefullyInSliceTestsWithoutStringRedisTemplate() {
        this.runner.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).doesNotHaveBean(SeedRedisKeyPrefix.class);
            assertThat(context).doesNotHaveBean(DistributedLock.class);
            assertThat(context).doesNotHaveBean(SeedReplayStore.class);
            assertThat(context).doesNotHaveBean(SeedIdempotencyStore.class);
            assertThat(context).doesNotHaveBean(SeedSlidingWindowRateLimiter.class);
        });
    }

    @Test
    void backsOffWhenDisabledByProperty() {
        this.runner
                .withBean(StringRedisTemplate.class, () -> mock(StringRedisTemplate.class))
                .withPropertyValues("seed.redis.enabled=false")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).doesNotHaveBean(SeedRedisKeyPrefix.class);
                    assertThat(context).doesNotHaveBean(DistributedLock.class);
                });
    }

    @Test
    void respectsCustomUserKeyPrefixBean() {
        this.runner
                .withBean(StringRedisTemplate.class, () -> mock(StringRedisTemplate.class))
                .withBean(SeedRedisKeyPrefix.class, () -> SeedRedisKeyPrefix.of("custom_app:"))
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context.getBean(SeedRedisKeyPrefix.class).rawPrefix()).isEqualTo("custom_app:");
                    assertThat(context).hasSingleBean(DistributedLock.class);
                });
    }
}
