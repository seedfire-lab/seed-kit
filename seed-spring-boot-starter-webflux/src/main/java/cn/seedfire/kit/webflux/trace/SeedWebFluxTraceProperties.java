package cn.seedfire.kit.webflux.trace;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.core.Ordered;

import cn.seedfire.kit.core.trace.TraceIds;

/**
 * WebFlux（响应式）链路追踪配置属性（前缀 {@code seed.webflux.trace}）。
 */
@ConfigurationProperties(prefix = "seed.webflux.trace")
public class SeedWebFluxTraceProperties {

    /** 是否启用 WebFlux 链路追踪自动装配（总开关）。 */
    private boolean enabled = true;

    /**
     * 是否注册默认入口 {@link TraceIdWebFilter}。
     * 边缘网关（如 SeedGate 由自定义 W1 过滤器统一丢弃外部伪造 {@code X-Trace-Id} 并签发新 ULID 时）应设为 {@code false}，
     * 仅保留 Micrometer Context Propagation 与 {@code WebClient} 出口透传。
     */
    private boolean filterEnabled = true;

    /** 链路追踪 HTTP 请求/响应头名称（默认 {@code X-Trace-Id}）。 */
    private String headerName = TraceIds.HEADER_TRACE_ID;

    /** 是否在 HTTP 响应头回写 {@code X-Trace-Id}。 */
    private boolean writeResponseHeader = true;

    /** 是否在自动装配时自动开启 Reactor {@code Hooks.enableAutomaticContextPropagation()}。 */
    private boolean enableAutomaticContextPropagation = true;

    /** {@link TraceIdWebFilter} 执行顺序（默认高优先级 {@code HIGHEST_PRECEDENCE + 10}）。 */
    private int filterOrder = Ordered.HIGHEST_PRECEDENCE + 10;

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
