package cn.seedfire.kit.web.trace;

import java.io.IOException;

import org.slf4j.MDC;
import org.springframework.http.HttpRequest;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;

import cn.seedfire.kit.core.trace.TraceIds;

/**
 * {@code RestClient} / {@code @HttpExchange} 出口请求 {@code X-Trace-Id} 自动透传拦截器。
 *
 * <p>当出站请求尚未显式携带目标 Header 时，自动读取当前线程 MDC 中合法的 {@code traceId} 并透传至下游。
 */
public class TraceIdClientHttpRequestInterceptor implements ClientHttpRequestInterceptor {

    private final String headerName;    // 出口请求透传的链路追踪头名称

    public TraceIdClientHttpRequestInterceptor() {
        this(TraceIds.HEADER_TRACE_ID);
    }

    public TraceIdClientHttpRequestInterceptor(String headerName) {
        this.headerName = (headerName == null || headerName.isBlank()) ? TraceIds.HEADER_TRACE_ID : headerName.strip();
    }

    @Override
    public ClientHttpResponse intercept(HttpRequest request,
                                        byte[] body,
                                        ClientHttpRequestExecution execution) throws IOException {
        if (!request.getHeaders().containsHeader(this.headerName)) {
            String traceId = TraceIds.sanitizeOrNull(MDC.get(TraceIds.MDC_TRACE_ID));
            if (traceId != null) {
                request.getHeaders().set(this.headerName, traceId);
            }
        }
        return execution.execute(request, body);
    }
}
