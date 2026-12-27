package cn.seedfire.kit.redis.lock;

import java.time.Duration;

/**
 * 阻塞等待模式下在限定时间内未能获取分布式锁（超时或线程中断）引发的异常。
 *
 * @since 0.5.2
 */
public class LockTimeoutException extends LockAcquireException {

    private static final long serialVersionUID = 1L;

    private final Duration waitTime;    // 配置的最大等待时长

    public LockTimeoutException(String lockName, Duration waitTime, String message) {
        super(lockName, message);
        this.waitTime = waitTime;
    }

    public LockTimeoutException(String lockName, Duration waitTime, String message, Throwable cause) {
        super(lockName, message, cause);
        this.waitTime = waitTime;
    }

    private LockTimeoutException(String lockName, Duration waitTime, String message, String userMessage) {
        super(lockName, message, userMessage, null);
        this.waitTime = waitTime;
    }

    static LockTimeoutException of(String lockName, Duration waitTime, boolean interrupted, String customMessage) {
        if (customMessage == null || customMessage.isEmpty()) {
            String defaultMessage = interrupted
                    ? "Interrupted while waiting for distributed lock '" + lockName + "'"
                    : "Timed out after " + waitTime + " waiting for distributed lock '" + lockName + "'";
            return new LockTimeoutException(lockName, waitTime, defaultMessage, (String) null);
        }
        return new LockTimeoutException(lockName, waitTime, customMessage, customMessage);
    }

    /** 返回本次等待抢锁配置的最大等待时长。 */
    public Duration waitTime() {
        return this.waitTime;
    }
}
