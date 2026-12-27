package cn.seedfire.kit.webflux.trace;

import org.springframework.core.Ordered;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;

import cn.seedfire.kit.core.trace.TraceIds;
import reactor.core.publisher.Mono;

/**
 * WebFlux 入口 {@code X-Trace-Id} 签发、清洗与 Reactor Context 注入过滤器。
 *
 * <p>在网关或响应式服务入口强制校验外部 {@code X-Trace-Id}（防日志注入），非法或缺失时生成 26 位 ULID，
 * 写入响应头、{@link ServerWebExchange} 属性以及 Reactor {@code Context}；配合
 * {@link MdcTraceThreadLocalAccessor} 与 {@code Hooks.enableAutomaticContextPropagation()} 实现全异步链路
 * MDC 自动透传。
 */
public class TraceIdWebFilter implements WebFilter, Ordered {

    private final String headerName;              // 链路追踪 HTTP 头名称
    private final boolean writeResponseHeader;    // 是否在响应头回写 traceId
    private final int order;                      // WebFilter 执行顺序

    public TraceIdWebFilter(String headerName, boolean writeResponseHeader, int order) {
        this.headerName = (headerName == null || headerName.isBlank()) ? TraceIds.HEADER_TRACE_ID : headerName.strip();
        this.writeResponseHeader = writeResponseHeader;
        this.order = order;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        String traceId = TraceIds.sanitizeOrGenerate(exchange.getRequest().getHeaders().getFirst(this.headerName));
        exchange.getAttributes().put(TraceIds.MDC_TRACE_ID, traceId);
        if (this.writeResponseHeader) {
            exchange.getResponse().getHeaders().set(this.headerName, traceId);
        }
        return Mono.defer(() -> chain.filter(exchange))
                .contextWrite(ctx -> ctx.put(TraceIds.MDC_TRACE_ID, traceId));
    }

    @Override
    public int getOrder() {
        return this.order;
    }
}
