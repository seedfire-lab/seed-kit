package cn.seedfire.kit.redis.lock;

/**
 * 声明式分布式锁获取失败的统一非受检基类异常。
 *
 * @since 0.5.2
 */
public class LockAcquireException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final String lockName;    // 业务锁名称

    public LockAcquireException(String lockName, String message) {
        super(message);
        this.lockName = lockName;
    }

    public LockAcquireException(String lockName, String message, Throwable cause) {
        super(message, cause);
        this.lockName = lockName;
    }

    /** 返回尝试获取的业务锁名称。 */
    public String lockName() {
        return this.lockName;
    }
}
