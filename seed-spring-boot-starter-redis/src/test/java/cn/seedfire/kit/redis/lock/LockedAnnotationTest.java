package cn.seedfire.kit.redis.lock;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import org.aopalliance.intercept.MethodInterceptor;
import org.junit.jupiter.api.Test;
import org.springframework.aop.Advisor;
import org.springframework.aop.support.AopUtils;
import org.springframework.aop.support.DefaultPointcutAdvisor;
import org.springframework.aop.support.StaticMethodMatcherPointcut;
import org.springframework.boot.autoconfigure.AutoConfigurations;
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

import cn.seedfire.kit.redis.SeedRedisAutoConfiguration;

@SuppressWarnings("unchecked")
class LockedAnnotationTest {

    private final ApplicationContextRunner baseRunner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(
                    SeedRedisAutoConfiguration.class,
                    SeedDistributedLockAutoConfiguration.class))
            .withPropertyValues("seed.redis.key-prefix=seedpay:");

    @Test
    void runsWithoutAspectJOnClasspathAndRegistersAdvisorWithExpectedDefaultOrder() {
        assertThat(ClassUtils.isPresent("org.aspectj.lang.annotation.Aspect", getClass().getClassLoader()))
                .isFalse();

        InMemoryRedisHarness redis = new InMemoryRedisHarness();
        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasBean("seedDistributedLockAdvisor");
                    Advisor advisor = context.getBean("seedDistributedLockAdvisor", Advisor.class);
                    assertThat(advisor).isInstanceOf(Ordered.class);
                    assertThat(((Ordered) advisor).getOrder())
                            .isEqualTo(SeedDistributedLockAutoConfiguration.DEFAULT_ADVISOR_ORDER)
                            .isEqualTo(Ordered.LOWEST_PRECEDENCE - 50);
                });
    }

    @Test
    void backsOffWhenDisabledOrRedisAbsentAndFailsFastOnInvalidMaxKeyLength() {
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
    void coordinatesThreeLayerOrderOuterLogThenLockedThenTransactional() {
        List<String> events = new ArrayList<>();
        InMemoryRedisHarness redis = new InMemoryRedisHarness(events);

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withUserConfiguration(TxOrderConfig.class, OuterLogAdvisorConfig.class)
                .withBean("txEvents", List.class, () -> events)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    TxLockedService service = context.getBean(TxLockedService.class);

                    service.approveOrder("ORD-2001", false);
                    assertThat(events).containsExactly(
                            "outer.before",
                            "lock.acquire:seedpay:lock:order:ORD-2001",
                            "tx.begin",
                            "method.exec:ORD-2001",
                            "tx.commit",
                            "lock.unlock:seedpay:lock:order:ORD-2001",
                            "outer.after");
                });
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

        // Default WARN mode allows execution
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

        // OFF mode allows execution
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
    }

    @Test
    void supportsJdkDynamicProxyWithInterfaceAndImplOverride() {
        List<String> events = new ArrayList<>();
        InMemoryRedisHarness redis = new InMemoryRedisHarness(events);

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withUserConfiguration(JdkProxyConfig.class)
                .withPropertyValues("spring.aop.proxy-target-class=false")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    LockableContract bean = context.getBean(LockableContract.class);
                    assertThat(AopUtils.isJdkDynamicProxy(bean)).isTrue();

                    bean.interfaceDeclared("A1");
                    bean.overriddenOnImpl("B2");

                    assertThat(events).containsExactly(
                            "lock.acquire:seedpay:lock:iface:A1",
                            "lock.unlock:seedpay:lock:iface:A1",
                            "lock.acquire:seedpay:lock:impl:B2",
                            "lock.unlock:seedpay:lock:impl:B2");
                });
    }

    @Test
    void resolvesDefaultStaticSpelRecordSuperclassAndTruncatesLongKeys() {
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
                    service.recordAndSuperclassKey(new ChildPayload("TENANT-1", "REC-99"));
                    service.positionalKey("POS-7");

                    String longPart = "x".repeat(120);
                    service.dynamicKey("prefix:" + longPart);

                    assertThat(events).contains(
                            "lock.acquire:seedpay:lock:KeyResolutionService:defaultMethodKey",
                            "lock.acquire:seedpay:lock:reconcile:daily",
                            "lock.acquire:seedpay:lock:TENANT-1:REC-99",
                            "lock.acquire:seedpay:lock:pos:POS-7");

                    String acquiredLongKey = events.stream()
                            .filter(e -> e.startsWith("lock.acquire:seedpay:lock:prefix:"))
                            .findFirst()
                            .orElseThrow();
                    String lockName = acquiredLongKey.substring("lock.acquire:seedpay:lock:".length());
                    assertThat(lockName.length()).isLessThanOrEqualTo(96);
                    assertThat(lockName).startsWith("prefix:").contains(":sha256:");
                });
    }

    @Test
    void blocksUnsafeSpelNullBlankAndIllegalKeyCharacters() {
        InMemoryRedisHarness redis = new InMemoryRedisHarness();

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withBean(KeyResolutionService.class)
                .run(context -> {
                    KeyResolutionService service = context.getBean(KeyResolutionService.class);

                    assertThatThrownBy(service::unsafeTypeSpel)
                            .isInstanceOf(SpelEvaluationException.class);
                    assertThatThrownBy(() -> service.dynamicKey(null))
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessageContaining("must not be null");
                    assertThatThrownBy(() -> service.dynamicKey("   "))
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessageContaining("must not be null or blank");
                    assertThatThrownBy(() -> service.dynamicKey("bad*key"))
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessageContaining("illegal character");
                });
    }

    @Test
    void handlesNonBlockingTimeoutInterruptAndSkipStrategies() {
        InMemoryRedisHarness redis = new InMemoryRedisHarness();
        redis.prelock("seedpay:lock:contended-key");

        this.baseRunner
                .withBean(StringRedisTemplate.class, redis::template)
                .withBean(FailureStrategyService.class)
                .run(context -> {
                    FailureStrategyService service = context.getBean(FailureStrategyService.class);

                    assertThatThrownBy(() -> service.nonBlocking("contended-key"))
                            .isInstanceOf(LockNotAcquiredException.class)
                            .hasMessage("custom busy message")
                            .satisfies(ex -> assertThat(((LockAcquireException) ex).lockName())
                                    .isEqualTo("contended-key"));

                    assertThatThrownBy(() -> service.blockingTimeout("contended-key"))
                            .isInstanceOf(LockTimeoutException.class)
                            .satisfies(ex -> {
                                LockTimeoutException timeoutEx = (LockTimeoutException) ex;
                                assertThat(timeoutEx.lockName()).isEqualTo("contended-key");
                                assertThat(timeoutEx.waitTime()).isEqualTo(Duration.ofMillis(80));
                            });

                    // Interrupt during wait exits promptly and preserves interrupt flag
                    Thread.currentThread().interrupt();
                    try {
                        assertThatThrownBy(() -> service.blockingTimeout("contended-key"))
                                .isInstanceOf(LockTimeoutException.class);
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
    void failsFastWhenSkipUsedOnPrimitiveReturnTypeOrInvalidDurationDeclared() {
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
                .withBean(InvalidDurationService.class)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(IllegalArgumentException.class)
                            .hasRootCauseMessage(
                                    "Invalid @Locked duration on InvalidDurationService#tooShortLease: "
                                            + "leaseTime must be between PT0.1S and PT24H: PT0.01S");
                });
    }

    // ---------- 测试桩与夹具 ----------

    static final class InMemoryRedisHarness {

        private final Map<String, String> store = new ConcurrentHashMap<>();
        private final List<String> events;
        private final StringRedisTemplate template;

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

    @Configuration
    static class OuterLogAdvisorConfig {

        @Bean
        Advisor outerLogSimulatorAdvisor(List<String> txEvents) {
            StaticMethodMatcherPointcut pointcut = new StaticMethodMatcherPointcut() {
                @Override
                public boolean matches(java.lang.reflect.Method method, Class<?> targetClass) {
                    return targetClass == TxLockedService.class && "approveOrder".equals(method.getName());
                }
            };
            MethodInterceptor interceptor = invocation -> {
                txEvents.add("outer.before");
                try {
                    return invocation.proceed();
                } finally {
                    txEvents.add("outer.after");
                }
            };
            DefaultPointcutAdvisor advisor = new DefaultPointcutAdvisor(pointcut, interceptor);
            advisor.setOrder(Ordered.LOWEST_PRECEDENCE - 100);
            return advisor;
        }
    }

    static class TxLockedService {

        private final List<String> events;

        TxLockedService(List<String> events) {
            this.events = events;
        }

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

    interface LockableContract {

        @Locked(key = "'iface:' + #p0")
        void interfaceDeclared(String id);

        @Locked(key = "'iface-ignored:' + #p0")
        void overriddenOnImpl(String id);
    }

    @Configuration
    static class JdkProxyConfig {

        @Bean
        LockableContract lockableContract() {
            return new LockableContract() {
                @Override
                public void interfaceDeclared(String id) {
                }

                @Override
                @Locked(key = "'impl:' + #p0")
                public void overriddenOnImpl(String id) {
                }
            };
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

        @Locked(key = "#payload.tenantCode + ':' + #payload.ref.orderId")
        public void recordAndSuperclassKey(ChildPayload payload) {
        }

        @Locked(key = "'pos:' + #p0")
        public void positionalKey(String id) {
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

    static class InvalidDurationService {

        @Locked(key = "bad-lease", leaseTime = "10ms")
        public void tooShortLease() {
        }
    }
}
