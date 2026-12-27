package cn.seedfire.kit.redis.lock;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.aop.Advisor;
import org.springframework.aop.support.AopUtils;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.aop.AopAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.expression.spel.SpelEvaluationException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.EnableTransactionManagement;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.AbstractPlatformTransactionManager;
import org.springframework.transaction.support.DefaultTransactionStatus;
import org.springframework.util.ClassUtils;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.AppenderBase;
import ch.qos.logback.core.read.ListAppender;
import cn.seedfire.kit.logging.SeedLoggingAutoConfiguration;
import cn.seedfire.kit.logging.methodlog.LogMethod;
import cn.seedfire.kit.logging.methodlog.SeedMethodLogAutoConfiguration;
import cn.seedfire.kit.redis.SeedRedisAutoConfiguration;

@SuppressWarnings("unchecked")
class LockedAnnotationTest {

    private final ApplicationContextRunner baseRunner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(
                    SeedRedisAutoConfiguration.class,
                    SeedDistributedLockAutoConfiguration.class))
            .withPropertyValues("seed.redis.key-prefix=seedpay:");

    @Test
    void runsWithoutAspectJOnClasspathAndEmitsNoAutoProxyingEligibilityWarnings() {
        assertThat(ClassUtils.isPresent("org.aspectj.lang.annotation.Aspect", getClass().getClassLoader()))
                .isFalse();

        Logger postProcessorLogger = (Logger) LoggerFactory.getLogger(
                "org.springframework.context.support.PostProcessorRegistrationDelegate");
        ListAppender<ILoggingEvent> appender = attachAppender(postProcessorLogger);
        try {
            InMemoryRedisHarness redis = new InMemoryRedisHarness();
            this.baseRunner
                    .withBean(StringRedisTemplate.class, redis::template)
                    .withBean(KeyResolutionService.class)
                    .run(context -> {
                        assertThat(context).hasNotFailed();
                        assertThat(context).hasBean("seedDistributedLockAdvisor");
                        Advisor advisor = context.getBean("seedDistributedLockAdvisor", Advisor.class);
                        assertThat(advisor).isInstanceOf(Ordered.class);
                        assertThat(((Ordered) advisor).getOrder())
                                .isEqualTo(SeedDistributedLockAutoConfiguration.DEFAULT_ADVISOR_ORDER)
                                .isEqualTo(Ordered.LOWEST_PRECEDENCE - 50);
                    });

            assertThat(appender.list)
                    .noneMatch(event -> event.getFormattedMessage().contains("not eligible for auto-proxying"));
        } finally {
            postProcessorLogger.detachAppender(appender);
        }
    }

    @Test
    void backsOffWhenDisabledOrRedisAbsentAndFailsFastOnInvalidProperties() {
        // Redis absent -> advisor backs off gracefully
        this.baseRunner.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).doesNotHaveBean(DistributedLock.class);
            assertThat(context).doesNotHaveBean("seedDistributedLockAdvisor");
        });

        InMemoryRedisHarness redis = new InMemoryRedisHarness();
        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withPropertyValues("seed.redis.lock.enabled=false")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).doesNotHaveBean("seedDistributedLockAdvisor");
                });

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withPropertyValues("seed.redis.lock.max-key-length=32")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(IllegalArgumentException.class)
                            .hasRootCauseMessage("seed.redis.lock.max-key-length must be between 64 and 512: 32");
                });

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withPropertyValues("seed.redis.lock.tx-guard=INVALID_MODE")
                .run(context -> assertThat(context).hasFailed());
    }

    @Test
    void executesLockedOutsideTransactionalOnCommitAndRollback() {
        List<String> events = new ArrayList<>();
        InMemoryRedisHarness redis = new InMemoryRedisHarness(events);

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withUserConfiguration(TxOrderConfig.class)
                .withBean("txEvents", List.class, () -> events)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    TxLockedService service = context.getBean(TxLockedService.class);

                    service.approveOrder("ORD-1001", false);
                    assertThat(events).containsExactly(
                            "lock.acquire:seedpay:lock:order:ORD-1001",
                            "tx.begin",
                            "method.exec:ORD-1001",
                            "tx.commit",
                            "lock.unlock:seedpay:lock:order:ORD-1001");

                    events.clear();
                    assertThatThrownBy(() -> service.approveOrder("ORD-1002", true))
                            .isInstanceOf(IllegalStateException.class)
                            .hasMessage("boom");
                    assertThat(events).containsExactly(
                            "lock.acquire:seedpay:lock:order:ORD-1002",
                            "tx.begin",
                            "method.exec:ORD-1002",
                            "tx.rollback",
                            "lock.unlock:seedpay:lock:order:ORD-1002");
                });
    }

    @Test
    void coordinatesRealLogMethodThenLockedThenTransactionalOnionOrder() {
        List<String> events = new ArrayList<>();
        InMemoryRedisHarness redis = new InMemoryRedisHarness(events);

        Logger serviceLogger = (Logger) LoggerFactory.getLogger(TxLockedService.class);
        Level previousLevel = serviceLogger.getLevel();
        serviceLogger.setLevel(Level.INFO);
        AppenderBase<ILoggingEvent> timelineAppender = new AppenderBase<>() {
            @Override
            protected void append(ILoggingEvent event) {
                String msg = event.getFormattedMessage();
                if (msg.startsWith("Enter TxLockedService#approveOrder")) {
                    events.add("log.enter");
                } else if (msg.startsWith("Exit TxLockedService#approveOrder")) {
                    events.add("log.exit");
                }
            }
        };
        timelineAppender.start();
        serviceLogger.addAppender(timelineAppender);

        try {
            new ApplicationContextRunner()
                    .withConfiguration(AutoConfigurations.of(
                            SeedLoggingAutoConfiguration.class,
                            SeedMethodLogAutoConfiguration.class,
                            SeedRedisAutoConfiguration.class,
                            SeedDistributedLockAutoConfiguration.class))
                    .withPropertyValues(
                            "seed.redis.key-prefix=seedpay:",
                            "seed.logging.method-log.enabled=true")
                    .withBean(StringRedisTemplate.class, redis::template)
                    .withUserConfiguration(TxOrderConfig.class)
                    .withBean("txEvents", List.class, () -> events)
                    .run(context -> {
                        assertThat(context).hasNotFailed();
                        assertThat(context).hasBean("seedMethodLogAdvisor");
                        assertThat(context).hasBean("seedDistributedLockAdvisor");

                        TxLockedService service = context.getBean(TxLockedService.class);
                        service.approveOrder("ORD-2001", false);
                        assertThat(events).containsExactly(
                                "log.enter",
                                "lock.acquire:seedpay:lock:order:ORD-2001",
                                "tx.begin",
                                "method.exec:ORD-2001",
                                "tx.commit",
                                "lock.unlock:seedpay:lock:order:ORD-2001",
                                "log.exit");
                    });
        } finally {
            serviceLogger.detachAppender(timelineAppender);
            serviceLogger.setLevel(previousLevel);
        }
    }

    @Test
    void enforcesTxGuardModesWhenLockAcquiredInsideActiveTransaction() {
        // FAIL mode blocks acquiring lock inside active transaction
        List<String> failEvents = new ArrayList<>();
        InMemoryRedisHarness failRedis = new InMemoryRedisHarness(failEvents);
        this.baseRunner
                .withBean(StringRedisTemplate.class, failRedis::template)
                .withUserConfiguration(TxOrderConfig.class)
                .withBean("txEvents", List.class, () -> failEvents)
                .withPropertyValues("seed.redis.lock.tx-guard=FAIL")
                .run(context -> {
                    OuterTxCaller caller = context.getBean(OuterTxCaller.class);
                    assertThatThrownBy(() -> caller.callInnerLocked("ORD-3001"))
                            .isInstanceOf(IllegalStateException.class)
                            .hasMessageContaining("active database transaction");
                    assertThat(failEvents).doesNotContain("lock.acquire:seedpay:lock:inner:ORD-3001");
                });

        // Default WARN mode logs WARN and allows execution
        Logger interceptorLogger = (Logger) LoggerFactory.getLogger(DistributedLockInterceptor.class);
        ListAppender<ILoggingEvent> warnAppender = attachAppender(interceptorLogger);
        try {
            List<String> warnEvents = new ArrayList<>();
            InMemoryRedisHarness warnRedis = new InMemoryRedisHarness(warnEvents);
            this.baseRunner
                    .withBean(StringRedisTemplate.class, warnRedis::template)
                    .withUserConfiguration(TxOrderConfig.class)
                    .withBean("txEvents", List.class, () -> warnEvents)
                    .run(context -> {
                        OuterTxCaller caller = context.getBean(OuterTxCaller.class);
                        assertThat(caller.callInnerLocked("ORD-3002")).isEqualTo("ok:ORD-3002");
                        assertThat(warnEvents).contains("lock.acquire:seedpay:lock:inner:ORD-3002");
                    });

            assertThat(warnAppender.list).anyMatch(event ->
                    event.getLevel() == Level.WARN
                            && event.getFormattedMessage().contains("inner:ORD-3002")
                            && event.getFormattedMessage().contains("active database transaction"));
        } finally {
            interceptorLogger.detachAppender(warnAppender);
        }

        // OFF mode logs nothing and allows execution
        ListAppender<ILoggingEvent> offAppender = attachAppender(interceptorLogger);
        try {
            List<String> offEvents = new ArrayList<>();
            InMemoryRedisHarness offRedis = new InMemoryRedisHarness(offEvents);
            this.baseRunner
                    .withBean(StringRedisTemplate.class, offRedis::template)
                    .withUserConfiguration(TxOrderConfig.class)
                    .withBean("txEvents", List.class, () -> offEvents)
                    .withPropertyValues("seed.redis.lock.tx-guard=OFF")
                    .run(context -> {
                        OuterTxCaller caller = context.getBean(OuterTxCaller.class);
                        assertThat(caller.callInnerLocked("ORD-3003")).isEqualTo("ok:ORD-3003");
                    });
            assertThat(offAppender.list).isEmpty();
        } finally {
            interceptorLogger.detachAppender(offAppender);
        }
    }

    @Test
    void supportsBothJdkAndCglibProxiesWithInterfaceParamNamesImplOverrideAndMetaAnnotation() {
        ApplicationContextRunner aopRunner = this.baseRunner
                .withConfiguration(AutoConfigurations.of(AopAutoConfiguration.class));

        // 1. JDK dynamic proxy (spring.aop.proxy-target-class=false) — verifies starter does not force CGLIB
        List<String> jdkEvents = new ArrayList<>();
        InMemoryRedisHarness jdkRedis = new InMemoryRedisHarness(jdkEvents);
        aopRunner
                .withBean(StringRedisTemplate.class, jdkRedis::template)
                .withBean(LockableContract.class, ConcreteLockableService::new)
                .withPropertyValues("spring.aop.proxy-target-class=false")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    LockableContract bean = context.getBean(LockableContract.class);
                    assertThat(AopUtils.isJdkDynamicProxy(bean)).isTrue();

                    bean.interfaceDeclared("A1");
                    bean.overriddenOnImpl("B2");
                    bean.metaAnnotated();

                    assertThat(jdkEvents).containsExactly(
                            "lock.acquire:seedpay:lock:iface:A1",
                            "lock.unlock:seedpay:lock:iface:A1",
                            "lock.acquire:seedpay:lock:impl:B2",
                            "lock.unlock:seedpay:lock:impl:B2",
                            "lock.acquire:seedpay:lock:meta:daily-job",
                            "lock.unlock:seedpay:lock:meta:daily-job");
                });

        // 2. Default CGLIB proxy (spring.aop.proxy-target-class=true) with mismatched impl param name
        List<String> cglibEvents = new ArrayList<>();
        InMemoryRedisHarness cglibRedis = new InMemoryRedisHarness(cglibEvents);
        aopRunner
                .withBean(StringRedisTemplate.class, cglibRedis::template)
                .withBean(ConcreteLockableService.class)
                .withPropertyValues("spring.aop.proxy-target-class=true")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    ConcreteLockableService bean = context.getBean(ConcreteLockableService.class);
                    assertThat(AopUtils.isCglibProxy(bean)).isTrue();

                    bean.interfaceDeclared("C3");
                    bean.overriddenOnImpl("D4");
                    bean.metaAnnotated();

                    assertThat(cglibEvents).containsExactly(
                            "lock.acquire:seedpay:lock:iface:C3",
                            "lock.unlock:seedpay:lock:iface:C3",
                            "lock.acquire:seedpay:lock:impl:D4",
                            "lock.unlock:seedpay:lock:impl:D4",
                            "lock.acquire:seedpay:lock:meta:daily-job",
                            "lock.unlock:seedpay:lock:meta:daily-job");
                });
    }

    @Test
    void resolvesDefaultStaticSpelRecordMapListElvisTernaryAndSurrogateSafeTruncation() {
        List<String> events = new ArrayList<>();
        InMemoryRedisHarness redis = new InMemoryRedisHarness(events);

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withBean(KeyResolutionService.class)
                .withPropertyValues("seed.redis.lock.max-key-length=96")
                .run(context -> {
                    KeyResolutionService service = context.getBean(KeyResolutionService.class);

                    service.defaultMethodKey();
                    service.staticKey();
                    service.billByLongId(42L);
                    service.recordAndSuperclassKey(new ChildPayload("TENANT-1", "REC-99"));
                    service.mapAndListKey(Map.of("tenant", "M1"), List.of("ITEM-7"));
                    service.elvisFallbackKey(null);
                    service.ternaryKey(true, "VIP-9");
                    service.positionalKey("POS-7");
                    service.aliasPositionalKey("ALIAS-8");

                    String rawLongKey = "prefix:" + "x".repeat(120);
                    service.dynamicKey(rawLongKey);

                    // Emoji '🔥' (\uD83D\uDD25) spans indices 63..64, right on the 64-char prefix cut boundary
                    String surrogateBoundaryKey = "a".repeat(63) + "\uD83D\uDD25" + "z".repeat(50);
                    service.dynamicKey(surrogateBoundaryKey);

                    assertThat(events).contains(
                            "lock.acquire:seedpay:lock:KeyResolutionService:defaultMethodKey",
                            "lock.acquire:seedpay:lock:reconcile:daily",
                            "lock.acquire:seedpay:lock:bill:42",
                            "lock.acquire:seedpay:lock:TENANT-1:REC-99",
                            "lock.acquire:seedpay:lock:M1:ITEM-7",
                            "lock.acquire:seedpay:lock:elvis:guest",
                            "lock.acquire:seedpay:lock:vip:VIP-9",
                            "lock.acquire:seedpay:lock:pos:POS-7",
                            "lock.acquire:seedpay:lock:alias:ALIAS-8");

                    String expectedHash16 = expectedSha256Hex16(rawLongKey);
                    String expectedTruncated = rawLongKey.substring(0, 64) + ":sha256:" + expectedHash16;
                    assertThat(expectedTruncated.length()).isLessThanOrEqualTo(96);
                    assertThat(events).contains("lock.acquire:seedpay:lock:" + expectedTruncated);

                    String expectedSurrogateHash = expectedSha256Hex16(surrogateBoundaryKey);
                    String expectedSurrogateSafe = "a".repeat(63) + ":sha256:" + expectedSurrogateHash;
                    assertThat(events).contains("lock.acquire:seedpay:lock:" + expectedSurrogateSafe);
                });
    }

    @Test
    void blocksUnsafeSpelNullConcatenationDereferenceAndTailIllegalCharacters() {
        InMemoryRedisHarness redis = new InMemoryRedisHarness();

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withBean(KeyResolutionService.class)
                .run(context -> {
                    KeyResolutionService service = context.getBean(KeyResolutionService.class);

                    // T(...) must be evaluated as SpEL and rejected by SimpleEvaluationContext
                    assertThatThrownBy(service::unsafeTypeSpel)
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessageContaining("KeyResolutionService#unsafeTypeSpel")
                            .hasCauseInstanceOf(SpelEvaluationException.class);

                    // Null dereference wrapped cleanly with method context
                    assertThatThrownBy(() -> service.recordAndSuperclassKey(null))
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessageContaining("KeyResolutionService#recordAndSuperclassKey")
                            .hasCauseInstanceOf(SpelEvaluationException.class);

                    // Prefix + null parameter must fail-fast instead of silently locking "order:null"
                    assertThatThrownBy(() -> service.prefixedKey(null))
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessageContaining("Resolved null segment '#orderId'")
                            .hasMessageContaining("KeyResolutionService#prefixedKey");

                    // Nested null field in concatenation must fail-fast instead of locking "TENANT-1:null"
                    assertThatThrownBy(() -> service.recordAndSuperclassKey(new ChildPayload("TENANT-1", null)))
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessageContaining("Resolved null segment '#payload.ref.orderId'");

                    assertThatThrownBy(() -> service.dynamicKey(null))
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessageContaining("must not be null");
                    assertThatThrownBy(() -> service.dynamicKey("   "))
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessageContaining("must not be null or blank");
                    assertThatThrownBy(() -> service.dynamicKey("bad*key"))
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessageContaining("illegal character");

                    // Over-length key (> 160 chars) with illegal wildcard/newline in tail must still be rejected
                    assertThatThrownBy(() -> service.dynamicKey("prefix:" + "a".repeat(180) + "*bad"))
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessageContaining("illegal character");
                    assertThatThrownBy(() -> service.dynamicKey("prefix:" + "a".repeat(180) + "\ninjected"))
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessageContaining("illegal character");
                });
    }

    @Test
    void handlesNonBlockingTimeoutInterruptUserMessageAndSkipStrategies() {
        InMemoryRedisHarness redis = new InMemoryRedisHarness();
        redis.prelock("seedpay:lock:contended-key");

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withBean(FailureStrategyService.class)
                .run(context -> {
                    FailureStrategyService service = context.getBean(FailureStrategyService.class);

                    // Explicit custom message -> getMessage() retains server diagnostics, userMessage() holds prompt
                    assertThatThrownBy(() -> service.nonBlocking("contended-key"))
                            .isInstanceOf(LockNotAcquiredException.class)
                            .hasMessageContaining("Failed to acquire distributed lock 'contended-key'")
                            .satisfies(ex -> {
                                LockAcquireException lockEx = (LockAcquireException) ex;
                                assertThat(lockEx.lockName()).isEqualTo("contended-key");
                                assertThat(lockEx.userMessage()).isEqualTo("custom busy message");
                            });

                    // Default message -> diagnostic getMessage() has lockName, userMessage() is null (leak-proof)
                    assertThatThrownBy(() -> service.nonBlockingDefaultMessage("contended-key"))
                            .isInstanceOf(LockNotAcquiredException.class)
                            .hasMessageContaining("contended-key")
                            .satisfies(ex -> assertThat(((LockAcquireException) ex).userMessage()).isNull());

                    assertThatThrownBy(() -> service.blockingTimeout("contended-key"))
                            .isInstanceOf(LockTimeoutException.class)
                            .hasMessageContaining("Timed out after")
                            .satisfies(ex -> {
                                LockTimeoutException timeoutEx = (LockTimeoutException) ex;
                                assertThat(timeoutEx.lockName()).isEqualTo("contended-key");
                                assertThat(timeoutEx.waitTime()).isEqualTo(Duration.ofMillis(80));
                                assertThat(timeoutEx.userMessage()).isNull();
                            });

                    // Interrupt triggered after initial contention during retry wait exits promptly & preserves flag
                    redis.interruptCallerOnNextFailure();
                    try {
                        assertThatThrownBy(() -> service.blockingTimeout("contended-key"))
                                .isInstanceOf(LockTimeoutException.class)
                                .hasMessageContaining("Interrupted while waiting");
                        assertThat(Thread.currentThread().isInterrupted()).isTrue();
                    } finally {
                        Thread.interrupted();
                    }

                    // SKIP returns null / skips void without running target method
                    assertThat(service.skipReference("contended-key")).isNull();
                    service.skipVoid("contended-key");
                    assertThat(service.invocations()).isZero();
                });
    }

    @Test
    void failsFastOnInvalidAnnotationDeclarationsAndUnproxyableMethods() {
        InMemoryRedisHarness redis = new InMemoryRedisHarness();

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withBean(InvalidPrimitiveSkipService.class)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(IllegalStateException.class)
                            .hasRootCauseMessage(
                                    "@Locked(onFail = FailStrategy.SKIP) cannot be applied to primitive return type 'int' "
                                            + "on InvalidPrimitiveSkipService#badSkip");
                });

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withBean(InvalidShortLeaseService.class)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasMessageContaining("Invalid @Locked duration on InvalidShortLeaseService#tooShortLease")
                            .hasRootCauseInstanceOf(IllegalArgumentException.class)
                            .hasRootCauseMessage("leaseTime must be between PT0.1S and PT24H: PT0.01S");
                });

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withBean(InvalidLongLeaseService.class)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasMessageContaining("InvalidLongLeaseService#tooLongLease")
                            .hasRootCauseInstanceOf(IllegalArgumentException.class);
                });

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withBean(InvalidNegativeWaitService.class)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasMessageContaining("InvalidNegativeWaitService#negativeWait")
                            .hasRootCauseInstanceOf(IllegalArgumentException.class);
                });

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withBean(InvalidExcessiveWaitService.class)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasMessageContaining("InvalidExcessiveWaitService#tooLongWait")
                            .hasRootCauseInstanceOf(IllegalArgumentException.class);
                });

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withBean(InvalidSpelSyntaxService.class)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasMessageContaining("Invalid SpEL expression in @Locked.key");
                });

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withBean(InvalidUnknownSpelVariableService.class)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(IllegalArgumentException.class)
                            .hasRootCauseMessage(
                                    "Unknown parameter variable '#ordrId' in @Locked.key "
                                            + "on InvalidUnknownSpelVariableService#typoVar");
                });

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withBean(InvalidOutOfBoundsPositionalService.class)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(IllegalArgumentException.class)
                            .hasRootCauseMessage(
                                    "Unknown parameter variable '#p2' in @Locked.key "
                                            + "on InvalidOutOfBoundsPositionalService#badPositional");
                });

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withBean(InvalidMissingHashStaticKeyService.class)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(IllegalArgumentException.class)
                            .hasMessageContaining("Suspected missing '#' in @Locked.key 'cmd.orderId'");
                });

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withBean(InvalidPrivateLockedService.class)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(IllegalStateException.class)
                            .hasMessageContaining("private method on InvalidPrivateLockedService#secretStep");
                });

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withBean(InvalidStaticLockedService.class)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(IllegalStateException.class)
                            .hasMessageContaining("static method on InvalidStaticLockedService#staticStep");
                });

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withBean(InvalidFinalMethodLockedService.class)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(IllegalStateException.class)
                            .hasMessageContaining("unproxyable final class or method");
                });

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withBean(InvalidFinalInterfaceMethodLockedService.class)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(IllegalStateException.class)
                            .hasMessageContaining("unproxyable final class or method");
                });
    }

    private static ListAppender<ILoggingEvent> attachAppender(Logger logger) {
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        return appender;
    }

    private static String expectedSha256Hex16(String input) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(16);
            for (int i = 0; i < 8; i++) {
                sb.append(String.format("%02x", digest[i]));
            }
            return sb.toString();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    // ---------- 测试桩与夹具 ----------

    static final class InMemoryRedisHarness {

        private final Map<String, String> store = new ConcurrentHashMap<>();
        private final List<String> events;
        private final StringRedisTemplate template;
        private final AtomicBoolean interruptOnNextFailure = new AtomicBoolean(false);

        InMemoryRedisHarness() {
            this(new ArrayList<>());
        }

        InMemoryRedisHarness(List<String> events) {
            this.events = events;
            this.template = mock(StringRedisTemplate.class);
            ValueOperations<String, String> valueOps = mock(ValueOperations.class);
            when(this.template.opsForValue()).thenReturn(valueOps);

            when(valueOps.setIfAbsent(anyString(), anyString(), any(Duration.class))).thenAnswer(inv -> {
                String key = inv.getArgument(0);
                String token = inv.getArgument(1);
                boolean acquired = this.store.putIfAbsent(key, token) == null;
                if (acquired) {
                    this.events.add("lock.acquire:" + key);
                } else if (this.interruptOnNextFailure.compareAndSet(true, false)) {
                    Thread.currentThread().interrupt();
                }
                return acquired;
            });

            when(this.template.execute(any(RedisScript.class), anyList(), any())).thenAnswer(inv -> {
                List<String> keys = inv.getArgument(1);
                String key = keys.get(0);
                String token = inv.getArgument(2).toString();
                boolean removed = this.store.remove(key, token);
                if (removed) {
                    this.events.add("lock.unlock:" + key);
                }
                return removed ? 1L : 0L;
            });
        }

        void prelock(String fullKey) {
            this.store.put(fullKey, "other-owner");
        }

        void interruptCallerOnNextFailure() {
            this.interruptOnNextFailure.set(true);
        }

        StringRedisTemplate template() {
            return this.template;
        }
    }

    @Configuration
    @EnableTransactionManagement
    static class TxOrderConfig {

        @Bean
        PlatformTransactionManager transactionManager(List<String> txEvents) {
            return new AbstractPlatformTransactionManager() {
                @Override
                protected Object doGetTransaction() {
                    return new Object();
                }

                @Override
                protected void doBegin(Object transaction, TransactionDefinition definition) {
                    txEvents.add("tx.begin");
                }

                @Override
                protected void doCommit(DefaultTransactionStatus status) {
                    txEvents.add("tx.commit");
                }

                @Override
                protected void doRollback(DefaultTransactionStatus status) {
                    txEvents.add("tx.rollback");
                }
            };
        }

        @Bean
        TxLockedService txLockedService(List<String> txEvents) {
            return new TxLockedService(txEvents);
        }

        @Bean
        OuterTxCaller outerTxCaller(TxLockedService txLockedService) {
            return new OuterTxCaller(txLockedService);
        }
    }

    static class TxLockedService {

        private final List<String> events;

        TxLockedService(List<String> events) {
            this.events = events;
        }

        @LogMethod(level = LogMethod.Level.INFO)
        @Locked(key = "'order:' + #orderId")
        @Transactional
        public void approveOrder(String orderId, boolean fail) {
            this.events.add("method.exec:" + orderId);
            if (fail) {
                throw new IllegalStateException("boom");
            }
        }

        @Locked(key = "'inner:' + #orderId")
        public String innerLocked(String orderId) {
            return "ok:" + orderId;
        }
    }

    static class OuterTxCaller {

        private final TxLockedService txLockedService;

        OuterTxCaller(TxLockedService txLockedService) {
            this.txLockedService = txLockedService;
        }

        @Transactional
        public String callInnerLocked(String orderId) {
            return this.txLockedService.innerLocked(orderId);
        }
    }

    @Target(ElementType.METHOD)
    @Retention(RetentionPolicy.RUNTIME)
    @Locked(key = "meta:daily-job", onFail = Locked.FailStrategy.SKIP)
    @interface DailyJobLock {
    }

    interface LockableContract {

        @Locked(key = "'iface:' + #contractId")
        void interfaceDeclared(String contractId);

        @Locked(key = "'iface-ignored:' + #contractId")
        void overriddenOnImpl(String contractId);

        @DailyJobLock
        void metaAnnotated();
    }

    static class ConcreteLockableService implements LockableContract {

        @Override
        public void interfaceDeclared(String differentImplParamName) {
        }

        @Override
        @Locked(key = "'impl:' + #implId")
        public void overriddenOnImpl(String implId) {
        }

        @Override
        public void metaAnnotated() {
        }
    }

    static class BasePayload {
        private final String tenantCode;

        BasePayload(String tenantCode) {
            this.tenantCode = tenantCode;
        }

        public String getTenantCode() {
            return this.tenantCode;
        }
    }

    static class ChildPayload extends BasePayload {
        private final OrderRef ref;

        ChildPayload(String tenantCode, String orderId) {
            super(tenantCode);
            this.ref = new OrderRef(orderId);
        }

        public OrderRef getRef() {
            return this.ref;
        }
    }

    record OrderRef(String orderId) {
    }

    static class KeyResolutionService {

        @Locked
        public void defaultMethodKey() {
        }

        @Locked(key = "reconcile:daily")
        public void staticKey() {
        }

        @Locked(key = "'bill:' + #billId")
        public void billByLongId(long billId) {
        }

        @Locked(key = "'order:' + #orderId")
        public void prefixedKey(String orderId) {
        }

        @Locked(key = "#payload.tenantCode + ':' + #payload.ref.orderId")
        public void recordAndSuperclassKey(ChildPayload payload) {
        }

        @Locked(key = "#headers['tenant'] + ':' + #items[0]")
        public void mapAndListKey(Map<String, String> headers, List<String> items) {
        }

        @Locked(key = "'elvis:' + (#orderId ?: 'guest')")
        public void elvisFallbackKey(String orderId) {
        }

        @Locked(key = "#vip ? ('vip:' + #orderId) : ('std:' + #orderId)")
        public void ternaryKey(boolean vip, String orderId) {
        }

        @Locked(key = "'pos:' + #p0")
        public void positionalKey(String id) {
        }

        @Locked(key = "'alias:' + #a0")
        public void aliasPositionalKey(String id) {
        }

        @Locked(key = "#key")
        public void dynamicKey(String key) {
        }

        @Locked(key = "T(java.lang.Runtime).getRuntime().toString()")
        public void unsafeTypeSpel() {
        }
    }

    static class FailureStrategyService {

        private final AtomicInteger count = new AtomicInteger();

        @Locked(key = "#lockKey", message = "custom busy message")
        public String nonBlocking(String lockKey) {
            this.count.incrementAndGet();
            return "ok";
        }

        @Locked(key = "#lockKey")
        public String nonBlockingDefaultMessage(String lockKey) {
            this.count.incrementAndGet();
            return "ok";
        }

        @Locked(key = "#lockKey", waitTime = "80ms")
        public String blockingTimeout(String lockKey) {
            this.count.incrementAndGet();
            return "ok";
        }

        @Locked(key = "#lockKey", onFail = Locked.FailStrategy.SKIP)
        public String skipReference(String lockKey) {
            this.count.incrementAndGet();
            return "ok";
        }

        @Locked(key = "#lockKey", onFail = Locked.FailStrategy.SKIP)
        public void skipVoid(String lockKey) {
            this.count.incrementAndGet();
        }

        int invocations() {
            return this.count.get();
        }
    }

    static class InvalidPrimitiveSkipService {

        @Locked(key = "bad-skip", onFail = Locked.FailStrategy.SKIP)
        public int badSkip() {
            return 1;
        }
    }

    static class InvalidShortLeaseService {

        @Locked(key = "bad-lease", leaseTime = "10ms")
        public void tooShortLease() {
        }
    }

    static class InvalidLongLeaseService {

        @Locked(key = "bad-lease-long", leaseTime = "48h")
        public void tooLongLease() {
        }
    }

    static class InvalidNegativeWaitService {

        @Locked(key = "bad-wait-neg", waitTime = "-1s")
        public void negativeWait() {
        }
    }

    static class InvalidExcessiveWaitService {

        @Locked(key = "bad-wait-long", waitTime = "120s")
        public void tooLongWait() {
        }
    }

    static class InvalidSpelSyntaxService {

        @Locked(key = "'unclosed")
        public void brokenSpel() {
        }
    }

    static class InvalidUnknownSpelVariableService {

        @Locked(key = "'order:' + #ordrId")
        public void typoVar(String orderId) {
        }
    }

    static class InvalidOutOfBoundsPositionalService {

        @Locked(key = "'order:' + #p2")
        public void badPositional(String orderId) {
        }
    }

    static class InvalidMissingHashStaticKeyService {

        @Locked(key = "cmd.orderId")
        public void forgotHash(OrderRef cmd) {
        }
    }

    static class InvalidPrivateLockedService {

        @Locked(key = "secret:job")
        private void secretStep() {
        }
    }

    static class InvalidStaticLockedService {

        @Locked(key = "static:job")
        public static void staticStep() {
        }
    }

    static class InvalidFinalMethodLockedService {

        @Locked(key = "final:job")
        public final void finalStep() {
        }
    }

    interface FinalMethodContract {

        @Locked(key = "final:iface:job")
        void finalInterfaceStep();
    }

    static class InvalidFinalInterfaceMethodLockedService implements FinalMethodContract {

        @Override
        public final void finalInterfaceStep() {
        }
    }
}
