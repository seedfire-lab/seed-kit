package cn.seedfire.kit.redis.lock;

/**
 * 非阻塞模式下未能立即获取分布式锁引发的异常。
 *
 * @since 0.5.2
 */
public class LockNotAcquiredException extends LockAcquireException {

    public LockNotAcquiredException(String lockName, String message) {
        super(lockName, message);
    }

    public LockNotAcquiredException(String lockName, String message, Throwable cause) {
        super(lockName, message, cause);
    }
}
