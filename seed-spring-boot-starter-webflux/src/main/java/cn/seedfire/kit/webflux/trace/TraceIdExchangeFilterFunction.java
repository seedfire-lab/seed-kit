package cn.seedfire.kit.webflux.trace;

import org.slf4j.MDC;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFilterFunction;
import org.springframework.web.reactive.function.client.ExchangeFunction;

import cn.seedfire.kit.core.trace.TraceIds;
import reactor.core.publisher.Mono;

/**
 * {@code WebClient} 出口请求 {@code X-Trace-Id} 自动透传过滤器。
 *
 * <p>优先从当前 Reactor {@code Context} 读取 {@code traceId}（缺失时回退读取当前线程 MDC），
 * 在出站请求尚未显式携带目标 Header 时自动透传至下游。
 */
public class TraceIdExchangeFilterFunction implements ExchangeFilterFunction {

    private final String headerName;

    public TraceIdExchangeFilterFunction() {
        this(TraceIds.HEADER_TRACE_ID);
    }

    public TraceIdExchangeFilterFunction(String headerName) {
        this.headerName = (headerName == null || headerName.isBlank()) ? TraceIds.HEADER_TRACE_ID : headerName.strip();
    }

    @Override
    public Mono<ClientResponse> filter(ClientRequest request, ExchangeFunction next) {
        if (request.headers().containsHeader(this.headerName)) {
            return next.exchange(request);
        }
        return Mono.deferContextual(ctx -> {
            String candidate = ctx.getOrDefault(TraceIds.MDC_TRACE_ID, null);
            if (candidate == null || candidate.isBlank()) {
                candidate = MDC.get(TraceIds.MDC_TRACE_ID);
            }
            String traceId = TraceIds.sanitizeOrNull(candidate);
            if (traceId == null) {
                return next.exchange(request);
            }
            ClientRequest mutated = ClientRequest.from(request)
                    .header(this.headerName, traceId)
                    .build();
            return next.exchange(mutated);
        });
    }
}
