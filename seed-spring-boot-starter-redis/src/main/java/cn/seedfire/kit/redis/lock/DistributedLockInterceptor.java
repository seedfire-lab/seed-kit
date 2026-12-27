package cn.seedfire.kit.redis.lock;

import java.util.Optional;

import org.aopalliance.intercept.MethodInterceptor;
import org.aopalliance.intercept.MethodInvocation;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.aop.framework.AopProxyUtils;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.util.ClassUtils;

import cn.seedfire.kit.redis.lock.DistributedLockMetadataResolver.LockMetadata;
import cn.seedfire.kit.redis.lock.SeedDistributedLockProperties.TxGuardMode;

/**
 * 声明式 {@link Locked} 无状态方法拦截器。
 *
 * <p>在加锁前按 {@code seed.redis.lock.tx-guard} 策略检查是否存在活跃数据库事务，
 * 随后委托 {@link DistributedLock#tryLock} 执行加锁并在 {@code try-with-resources} 中安全释放。
 */
final class DistributedLockInterceptor implements MethodInterceptor {

    private static final Logger log = LoggerFactory.getLogger(DistributedLockInterceptor.class);
    private static final String TX_SYNC_MANAGER_CLASS =
            "org.springframework.transaction.support.TransactionSynchronizationManager";

    private final DistributedLockMetadataResolver metadataResolver;
    private final DistributedLockKeyResolver keyResolver;
    private final ObjectProvider<DistributedLock> lockProvider;
    private final TxGuardMode txGuardMode;
    private final boolean springTxPresent;

    DistributedLockInterceptor(
            DistributedLockMetadataResolver metadataResolver,
            DistributedLockKeyResolver keyResolver,
            ObjectProvider<DistributedLock> lockProvider,
            SeedDistributedLockProperties properties,
            ClassLoader classLoader) {
        this.metadataResolver = metadataResolver;
        this.keyResolver = keyResolver;
        this.lockProvider = lockProvider;
        this.txGuardMode = properties.getTxGuard();
        this.springTxPresent = ClassUtils.isPresent(TX_SYNC_MANAGER_CLASS, classLoader);
    }

    @Override
    public Object invoke(MethodInvocation invocation) throws Throwable {
        Class<?> targetClass = invocation.getThis() != null
                ? AopProxyUtils.ultimateTargetClass(invocation.getThis())
                : invocation.getMethod().getDeclaringClass();
        LockMetadata metadata = this.metadataResolver.resolve(invocation.getMethod(), targetClass);
        if (!metadata.matched()) {
            return invocation.proceed();
        }

        String lockName = this.keyResolver.resolve(metadata, invocation);
        guardActiveTransaction(metadata, lockName);

        DistributedLock distributedLock = this.lockProvider.getObject();
        Optional<DistributedLock.LockHandle> acquired = distributedLock.tryLock(
                lockName, metadata.leaseTime(), metadata.waitTime());

        if (acquired.isPresent()) {
            try (DistributedLock.LockHandle ignored = acquired.get()) {
                return invocation.proceed();
            }
        }

        return handleAcquireFailure(metadata, lockName);
    }

    private void guardActiveTransaction(LockMetadata metadata, String lockName) {
        if (this.txGuardMode == TxGuardMode.OFF || !this.springTxPresent) {
            return;
        }
        if (!SpringTransactionProbe.isActualTransactionActive()) {
            return;
        }

        String detail = "Distributed lock '" + lockName + "' on " + metadata.methodDisplay()
                + " is being acquired inside an active database transaction. "
                + "Move @Locked outside @Transactional or verify advisor ordering.";
        if (this.txGuardMode == TxGuardMode.FAIL) {
            throw new IllegalStateException(detail);
        }
        log.warn(detail);
    }

    private static Object handleAcquireFailure(LockMetadata metadata, String lockName) {
        if (metadata.onFail() == Locked.FailStrategy.SKIP) {
            return null;
        }
        if (metadata.waitTime().isZero()) {
            String message = metadata.customMessage().isEmpty()
                    ? "Failed to acquire distributed lock '" + lockName + "'"
                    : metadata.customMessage();
            throw new LockNotAcquiredException(lockName, message);
        }
        String defaultMessage = Thread.currentThread().isInterrupted()
                ? "Interrupted while waiting for distributed lock '" + lockName + "'"
                : "Timed out after " + metadata.waitTime() + " waiting for distributed lock '" + lockName + "'";
        String message = metadata.customMessage().isEmpty() ? defaultMessage : metadata.customMessage();
        throw new LockTimeoutException(lockName, metadata.waitTime(), message);
    }

    /** 类路径物理隔离探针，避免无 {@code spring-tx} 依赖时触发 {@code NoClassDefFoundError}。 */
    private static final class SpringTransactionProbe {

        private static boolean isActualTransactionActive() {
            return TransactionSynchronizationManager.isActualTransactionActive();
        }
    }
}
