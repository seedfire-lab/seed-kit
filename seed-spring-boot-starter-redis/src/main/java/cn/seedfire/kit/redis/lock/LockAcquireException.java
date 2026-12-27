package cn.seedfire.kit.redis.lock;

/**
 * 声明式分布式锁获取失败的统一非受检基类异常。
 *
 * <p>{@link #getMessage()} 始终携带完整排障或提示信息；当业务在 {@link Locked#message()} 中显式配置了提示文案时，
 * {@link #userMessage()} 返回该面向调用方的安全文案，未配置时返回 {@code null}（避免全局异常处理器误将内部
 * {@code lockName} 结构直接暴露给前端）。
 *
 * @since 0.5.2
 */
public class LockAcquireException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final String lockName;       // 业务锁名称
    private final String userMessage;    // 显式配置的面向用户提示文案（未配置时为 null）

    public LockAcquireException(String lockName, String message) {
        this(lockName, message, null, null);
    }

    public LockAcquireException(String lockName, String message, Throwable cause) {
        this(lockName, message, null, cause);
    }

    protected LockAcquireException(String lockName, String message, String userMessage, Throwable cause) {
        super(message, cause);
        this.lockName = lockName;
        this.userMessage = (userMessage == null || userMessage.isBlank()) ? null : userMessage;
    }

    /** 返回尝试获取的业务锁名称。 */
    public String lockName() {
        return this.lockName;
    }

    /** 返回 {@link Locked#message()} 显式配置的提示文案；未配置时返回 {@code null}。 */
    public String userMessage() {
        return this.userMessage;
    }
}
