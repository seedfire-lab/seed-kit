package cn.seedfire.kit.web.trace;

import java.io.IOException;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.web.filter.OncePerRequestFilter;

import cn.seedfire.kit.core.trace.TraceIds;

/**
 * Servlet 入口 {@code X-Trace-Id} 签发、清洗与 MDC 绑定过滤器。
 *
 * <p>外部传入的 Header 经 {@link TraceIds#sanitizeOrGenerate(String)} 校验清洗（防日志注入），
 * 非法或缺失时自动签发 26 位 ULID；同时写入响应头与请求属性，并在 {@code finally} 块中精准恢复或移除
 * {@code traceId}（绝不无脑 {@code MDC.clear()}）。
 *
 * <p><b>已知边界</b>：遵循 {@link OncePerRequestFilter} 默认行为，不拦截 {@code ASYNC} 与容器 {@code ERROR} 二次分发。
 */
public class TraceIdFilter extends OncePerRequestFilter implements Ordered {

    private final String headerName;              // 链路追踪 HTTP 头名称
    private final boolean writeResponseHeader;    // 是否在响应头回写 traceId
    private final int order;                      // Filter 执行顺序

    public TraceIdFilter(String headerName, boolean writeResponseHeader, int order) {
        this.headerName = (headerName == null || headerName.isBlank()) ? TraceIds.HEADER_TRACE_ID : headerName.strip();
        this.writeResponseHeader = writeResponseHeader;
        this.order = order;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String traceId = TraceIds.sanitizeOrGenerate(request.getHeader(this.headerName));
        String previous = MDC.get(TraceIds.MDC_TRACE_ID);
        MDC.put(TraceIds.MDC_TRACE_ID, traceId);
        request.setAttribute(TraceIds.MDC_TRACE_ID, traceId);
        if (this.writeResponseHeader) {
            response.setHeader(this.headerName, traceId);
        }
        try {
            filterChain.doFilter(request, response);
        } finally {
            if (previous == null) {
                MDC.remove(TraceIds.MDC_TRACE_ID);
            } else {
                MDC.put(TraceIds.MDC_TRACE_ID, previous);
            }
        }
    }

    @Override
    public int getOrder() {
        return this.order;
    }
}
