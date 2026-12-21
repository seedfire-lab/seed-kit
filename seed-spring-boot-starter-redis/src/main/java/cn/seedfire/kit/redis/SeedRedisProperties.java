package cn.seedfire.kit.redis;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * SeedKit 无状态 Redis 治理基线配置属性（前缀 {@code seed.redis}）。
 *
 * <p>当 {@code seed.redis.enabled=true} 且容器中存在 {@code StringRedisTemplate} 时，
 * {@link #keyPrefix} 为必填项（如 {@code seednotify:}、{@code seedpay:}），未配置或格式非法将在启动期直接 fail-fast。
 */
@ConfigurationProperties(prefix = "seed.redis")
public class SeedRedisProperties {

    /** 是否启用 SeedKit Redis 治理组件自动装配（默认 {@code true}）。 */
    private boolean enabled = true;

    /**
     * 强制命名空间 Key 前缀（如 {@code seednotify:} 或 {@code seednotify}，自动归一化为带尾冒号）。
     *
     * <p>去掉可选尾冒号后须匹配 {@code ^[a-z0-9][a-z0-9_-]{1,31}$}，对齐全局蓝图 {@code seed<app>:*} 隔离契约。
     */
    private String keyPrefix;

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getKeyPrefix() {
        return keyPrefix;
    }

    public void setKeyPrefix(String keyPrefix) {
        this.keyPrefix = keyPrefix;
    }
}
