package cn.seedfire.kit.redis.lock;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * 声明式分布式锁切面配置属性（前缀 {@code seed.redis.lock}）。
 *
 * <p>单字段与边界校验统一收口在 {@link #validate()} 中，由 {@link SeedDistributedLockAutoConfiguration}
 * 在自动装配阶段集中触发 fail-fast。
 *
 * @since 0.5.2
 */
@ConfigurationProperties(prefix = "seed.redis.lock")
public class SeedDistributedLockProperties {

    /** 允许配置的最小业务锁键长度上限。 */
    public static final int MIN_MAX_KEY_LENGTH = 64;

    /** 允许配置的最大业务锁键长度上限。 */
    public static final int MAX_MAX_KEY_LENGTH = 512;

    /** 默认业务锁键长度上限（超出触发可读前缀 + SHA-256 截断）。 */
    public static final int DEFAULT_MAX_KEY_LENGTH = 160;

    private boolean enabled = true;                                                          // 是否启用 @Locked 声明式切面
    private int advisorOrder = SeedDistributedLockAutoConfiguration.DEFAULT_ADVISOR_ORDER;   // 锁切面 Advisor 顺序
    private TxGuardMode txGuard = TxGuardMode.WARN;                                          // 活跃事务内加锁检测策略
    private int maxKeyLength = DEFAULT_MAX_KEY_LENGTH;                                       // 业务 lockName 最大长度

    public boolean isEnabled() {
        return this.enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public int getAdvisorOrder() {
        return this.advisorOrder;
    }

    public void setAdvisorOrder(int advisorOrder) {
        this.advisorOrder = advisorOrder;
    }

    public TxGuardMode getTxGuard() {
        return this.txGuard;
    }

    public void setTxGuard(TxGuardMode txGuard) {
        this.txGuard = txGuard;
    }

    public int getMaxKeyLength() {
        return this.maxKeyLength;
    }

    public void setMaxKeyLength(int maxKeyLength) {
        this.maxKeyLength = maxKeyLength;
    }

    /** 集中校验配置合法性，非法值在启动期 fail-fast 抛出 {@link IllegalArgumentException}。 */
    public void validate() {
        if (this.txGuard == null) {
            throw new IllegalArgumentException("seed.redis.lock.tx-guard must not be null");
        }
        if (this.maxKeyLength < MIN_MAX_KEY_LENGTH || this.maxKeyLength > MAX_MAX_KEY_LENGTH) {
            throw new IllegalArgumentException(
                    "seed.redis.lock.max-key-length must be between "
                            + MIN_MAX_KEY_LENGTH + " and " + MAX_MAX_KEY_LENGTH + ": " + this.maxKeyLength);
        }
    }

    /** 活跃数据库事务内触发加锁时的防护策略。 */
    public enum TxGuardMode {
        WARN,    // 打印高辨识度 WARN 日志并放行（默认）
        FAIL,    // 直接抛出 IllegalStateException 阻断（推荐用于开发/测试或强约束服务）
        OFF      // 关闭检测
    }
}
