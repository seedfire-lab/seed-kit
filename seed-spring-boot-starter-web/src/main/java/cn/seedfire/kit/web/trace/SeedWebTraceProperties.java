package cn.seedfire.kit.web.trace;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.core.Ordered;

import cn.seedfire.kit.core.trace.TraceIds;

/**
 * Servlet（Spring MVC）链路追踪配置属性（前缀 {@code seed.web.trace}）。
 */
@ConfigurationProperties(prefix = "seed.web.trace")
public class SeedWebTraceProperties {

    private boolean enabled = true;                               // 是否启用 Servlet 链路追踪过滤器与 RestClient 出口透传
    private String headerName = TraceIds.HEADER_TRACE_ID;         // 链路追踪 HTTP 请求/响应头名称（默认 X-Trace-Id）
    private boolean writeResponseHeader = true;                   // 是否在 HTTP 响应头回写 X-Trace-Id
    private int filterOrder = Ordered.HIGHEST_PRECEDENCE + 10;    // TraceIdFilter 执行顺序（默认 HIGHEST_PRECEDENCE + 10）

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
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

    public int getFilterOrder() {
        return filterOrder;
    }

    public void setFilterOrder(int filterOrder) {
        this.filterOrder = filterOrder;
    }
}
