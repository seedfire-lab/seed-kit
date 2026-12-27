package cn.seedfire.kit.redis.lock;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * 声明式 Redis 分布式锁注解（短任务专用，严禁在活跃数据库事务内使用）。
 *
 * <p>遵循标准 Spring AOP 代理边界：不拦截同类内部 {@code this.xxx()} 自调用、
 * {@code private}/{@code static} 方法及 CGLIB 无法代理的 {@code final} 类/方法。
 * 当同时标注 {@code @Transactional} 时，内置切面顺序（{@code LOWEST_PRECEDENCE - 50}）默认位于事务外层，
 * 确保事务提交或回滚完成后再释放锁。
 *
 * <p>支持标注在方法上或作为元注解组合使用。默认空 {@code key} 生成 {@code <SimpleClassName>:<methodName>}，
 * 若不同包下存在同名类且方法名相同，请显式指定业务前缀避免键冲突。
 *
 * @since 0.5.2
 */
@Target({ElementType.METHOD, ElementType.ANNOTATION_TYPE})
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface Locked {

    /**
     * 业务锁键（支持只读 SpEL 表达式，如 {@code "'order:' + #orderId"}、{@code "#cmd.orderId"}，
     * 仅允许访问 public getter / public 字段 / {@code record} 访问器；
     * 若仅包含 {@code [A-Za-z0-9_.:/-]} 则直接按纯静态业务键处理，如 {@code "reconcile:daily"}）。
     *
     * <p>留空时默认生成 {@code <TargetSimpleClassName>:<methodName>}，适用于无参定时任务或全局防重。
     */
    String key() default "";

    /**
     * 锁租约时长（支持 Spring Duration 格式，如 {@code "30s"}、{@code "500ms"}、{@code "PT1M"}）。
     * 须落在 {@code [100ms, 24h]} 区间内，默认 {@code "30s"}。
     */
    String leaseTime() default "30s";

    /**
     * 最大等待获取锁时长（支持 Spring Duration 格式，默认 {@code "0s"}）。
     * {@code 0s} 等价于非阻塞立即失败；{@code > 0} 时在 {@code (0, 60s]} 内走单调时钟随机退避轮询。
     */
    String waitTime() default "0s";

    /** 获取锁失败时的处理策略（默认抛出异常）。 */
    FailStrategy onFail() default FailStrategy.THROW_EXCEPTION;

    /**
     * 自定义抢锁失败异常消息（留空使用内置排障消息，仅在 {@link FailStrategy#THROW_EXCEPTION} 下生效；
     * 显式配置后同步暴露于 {@link LockAcquireException#userMessage()} 供全局异常处理器安全透出）。
     */
    String message() default "";

    /** 获取锁失败时的处理策略枚举。 */
    enum FailStrategy {
        THROW_EXCEPTION,    // 非阻塞抛 LockNotAcquiredException，等待超时抛 LockTimeoutException
        SKIP                // 静默跳过（void 直接返回，引用类型返回 null；禁止标注在基本类型返回值方法上）
    }
}
