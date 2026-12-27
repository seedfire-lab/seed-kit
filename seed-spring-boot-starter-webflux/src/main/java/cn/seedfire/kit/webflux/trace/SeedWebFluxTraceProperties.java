package cn.seedfire.kit.webflux.trace;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.core.Ordered;

import cn.seedfire.kit.core.trace.TraceIds;

/**
 * WebFlux（响应式）链路追踪配置属性（前缀 {@code seed.webflux.trace}）。
 */
@ConfigurationProperties(prefix = "seed.webflux.trace")
public class SeedWebFluxTraceProperties {

    private boolean enabled = true;                             // 是否启用 WebFlux 链路追踪自动装配（总开关）
    private boolean filterEnabled = true;                       // 是否注册默认入口 TraceIdWebFilter（边缘网关自定义签发时可关闭）
    private String headerName = TraceIds.HEADER_TRACE_ID;       // 链路追踪 HTTP 请求/响应头名称（默认 X-Trace-Id）
    private boolean writeResponseHeader = true;                 // 是否在 HTTP 响应头回写 X-Trace-Id
    private boolean enableAutomaticContextPropagation = true;   // 是否自动开启 Reactor Hooks.enableAutomaticContextPropagation()
    private int filterOrder = Ordered.HIGHEST_PRECEDENCE + 10;  // TraceIdWebFilter 执行顺序（默认 HIGHEST_PRECEDENCE + 10）

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public boolean isFilterEnabled() {
        return filterEnabled;
    }

    public void setFilterEnabled(boolean filterEnabled) {
        this.filterEnabled = filterEnabled;
    }

    public String getHeaderName() {
        return headerName;
    }

    public void setHeaderName(String headerName) {
        this.headerName = (headerName == null || headerName.isBlank()) ? TraceIds.HEADER_TRACE_ID : headerName.strip();
    }

    public boolean isWriteResponseHeader() {
        return writeResponseHeader;
    }

    public void setWriteResponseHeader(boolean writeResponseHeader) {
        this.writeResponseHeader = writeResponseHeader;
    }

    public boolean isEnableAutomaticContextPropagation() {
        return enableAutomaticContextPropagation;
    }

    public void setEnableAutomaticContextPropagation(boolean enableAutomaticContextPropagation) {
        this.enableAutomaticContextPropagation = enableAutomaticContextPropagation;
    }

    public int getFilterOrder() {
        return filterOrder;
    }

    public void setFilterOrder(int filterOrder) {
        this.filterOrder = filterOrder;
    }
}
