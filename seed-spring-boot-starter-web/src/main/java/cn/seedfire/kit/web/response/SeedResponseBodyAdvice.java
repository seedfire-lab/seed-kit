package cn.seedfire.kit.web.response;

import java.time.Instant;

import jakarta.servlet.http.HttpServletRequest;

import org.slf4j.MDC;
import org.springframework.core.MethodParameter;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.http.server.ServerHttpRequest;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.servlet.mvc.method.annotation.ResponseBodyAdvice;

import cn.seedfire.kit.core.api.ApiResponse;
import cn.seedfire.kit.core.trace.TraceIds;

/**
 * 成功路径 {@link ApiResponse} 自动补齐增强器。
 *
 * <p>当控制器直接返回 {@code ApiResponse.ok(data)}（含声明返回类型为 {@code Object} 或
 * {@code ResponseEntity<?>} 的端点）时，自动从当前线程 MDC（回退请求属性）读取合法 {@code traceId}
 * 并补齐缺失的 {@code timestamp}；非 {@link ApiResponse} 返回体原样透传，不影响 Actuator、文件下载等端点。
 *
 * <p>若链路过滤器未启用且上下文中无 {@code traceId}，保持 {@code null}，绝不凭空伪造日志中查不到的孤立 ULID。
 */
@ControllerAdvice
@Order(Ordered.LOWEST_PRECEDENCE)
public class SeedResponseBodyAdvice implements ResponseBodyAdvice<Object> {

    @Override
    public boolean supports(MethodParameter returnType, Class<? extends HttpMessageConverter<?>> converterType) {
        return true;
    }

    @Override
    public Object beforeBodyWrite(Object body,
                                  MethodParameter returnType,
                                  MediaType selectedContentType,
                                  Class<? extends HttpMessageConverter<?>> selectedConverterType,
                                  ServerHttpRequest request,
                                  ServerHttpResponse response) {
        if (!(body instanceof ApiResponse<?> apiResponse)) {
            return body;
        }
        String traceId = apiResponse.traceId();
        Instant timestamp = apiResponse.timestamp();
        boolean changed = false;

        if (traceId == null || traceId.isBlank()) {
            String resolved = resolveTraceId(request);
            if (resolved != null) {
                traceId = resolved;
                changed = true;
            } else if (traceId != null) {
                traceId = null;
                changed = true;
            }
        }
        if (timestamp == null) {
            timestamp = Instant.now();
            changed = true;
        }
        return changed ? apiResponse.withTraceIdAndTimestamp(traceId, timestamp) : apiResponse;
    }

    private static String resolveTraceId(ServerHttpRequest request) {
        var fromMdc = TraceIds.sanitizeOrNull(MDC.get(TraceIds.MDC_TRACE_ID));
        if (fromMdc != null) {
            return fromMdc;
        }
        if (request instanceof ServletServerHttpRequest servletRequest) {
            HttpServletRequest rawRequest = servletRequest.getServletRequest();
            Object traceAttr = rawRequest.getAttribute(TraceIds.MDC_TRACE_ID);
            if (traceAttr instanceof String attrValue) {
                return TraceIds.sanitizeOrNull(attrValue);
            }
        }
        return null;
    }
}
