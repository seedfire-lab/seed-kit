package cn.seedfire.kit.redis.lock;

/**
 * 非阻塞模式下未能立即获取分布式锁引发的异常。
 *
 * @since 0.5.2
 */
public class LockNotAcquiredException extends LockAcquireException {

    private static final long serialVersionUID = 1L;

    public LockNotAcquiredException(String lockName, String message) {
        super(lockName, message);
    }

    public LockNotAcquiredException(String lockName, String message, Throwable cause) {
        super(lockName, message, cause);
    }

    private LockNotAcquiredException(String lockName, String message, String userMessage) {
        super(lockName, message, userMessage, null);
    }

    static LockNotAcquiredException of(String lockName, String customMessage) {
        if (customMessage == null || customMessage.isEmpty()) {
            return new LockNotAcquiredException(
                    lockName, "Failed to acquire distributed lock '" + lockName + "'", (String) null);
        }
        return new LockNotAcquiredException(lockName, customMessage, customMessage);
    }
}
