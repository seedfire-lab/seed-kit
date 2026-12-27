package cn.seedfire.kit.web.response;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Servlet 统一响应增强配置属性（前缀 {@code seed.web.response}）。
 */
@ConfigurationProperties(prefix = "seed.web.response")
public class SeedWebResponseProperties {

    private boolean enrichEnabled = true;    // 是否自动为 ApiResponse 补齐缺失的 traceId 与 timestamp

    public boolean isEnrichEnabled() {
        return this.enrichEnabled;
    }

    public void setEnrichEnabled(boolean enrichEnabled) {
        this.enrichEnabled = enrichEnabled;
    }
}
