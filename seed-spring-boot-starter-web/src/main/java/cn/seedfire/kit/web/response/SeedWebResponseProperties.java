package cn.seedfire.kit.web.response;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Servlet 统一响应增强配置属性（前缀 {@code seed.web.response}）。
 */
@ConfigurationProperties(prefix = "seed.web.response")
public class SeedWebResponseProperties {

    /** 是否自动为控制器返回的 {@code ApiResponse} 补齐缺失的 {@code traceId} 与 {@code timestamp}。 */
    private boolean enrichEnabled = true;

    public boolean isEnrichEnabled() {
        return this.enrichEnabled;
    }

    public void setEnrichEnabled(boolean enrichEnabled) {
        this.enrichEnabled = enrichEnabled;
    }
}
