package cn.seedfire.kit.web.exception;

import jakarta.servlet.http.HttpServletRequest;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

import cn.seedfire.kit.core.api.ApiResponse;
import cn.seedfire.kit.core.api.SeedApiException;
import cn.seedfire.kit.core.trace.TraceIds;

/**
 * 统一的 {@link SeedApiException} 错误响应渲染器（供 MVC 全局异常处理与 Servlet Filter 层共享）。
 *
 * <p>集中执行以下规则，保障 Controller / AOP 层与 Servlet Filter 层输出完全一致的 5 字段 {@link ApiResponse}：
 * <ul>
 *   <li>5xx 异常打 {@code ERROR [API_ERR]} 日志并屏蔽 {@code detail}（响应 {@code data} 为 {@code null}）；</li>
 *   <li>4xx 异常打 {@code WARN [API_WARN]} 日志并透传轻量 {@code detail}；</li>
 *   <li>优先从 MDC 回填合法 {@code traceId}，其次回退请求属性中的 {@code traceId}。</li>
 * </ul>
 *
 * @since 0.5.3
 */
public class SeedApiErrorRenderer {

    private static final Logger log = LoggerFactory.getLogger(SeedApiErrorRenderer.class);

    private final SeedWebExceptionProperties properties;    // 全局异常处理配置属性

    public SeedApiErrorRenderer(SeedWebExceptionProperties properties) {
        this.properties = properties == null ? new SeedWebExceptionProperties() : properties;
    }

    /** 渲染 {@link SeedApiException} 为标准 5 字段 {@link ApiResponse} 并记录分级日志。 */
    public ApiResponse<Object> renderBody(SeedApiException ex, HttpServletRequest request) {
        var traceId = resolveTraceId(request);
        if (ex.isServerError()) {
            log.error("[API_ERR] traceId={} status={} code={} message={}",
                    traceId, ex.httpStatus(), ex.errorCode(), ex.getMessage(), ex);
        } else {
            log.warn("[API_WARN] traceId={} status={} code={} message={}",
                    traceId, ex.httpStatus(), ex.errorCode(), ex.getMessage());
        }

        var message = (ex.getMessage() == null || ex.getMessage().isBlank())
                ? (ex.isServerError() ? this.properties.getDefaultInternalErrorMessage() : ex.errorCode())
                : ex.getMessage();
        Object data = ex.isServerError() ? null : ex.detail();
        return ApiResponse.error(ex.errorCode(), message, data, traceId);
    }

    /** 渲染 {@link SeedApiException} 为显式声明 {@code application/json} 的 {@link ResponseEntity}。 */
    public ResponseEntity<ApiResponse<Object>> renderResponseEntity(SeedApiException ex, HttpServletRequest request) {
        var responseBody = renderBody(ex, request);
        return ResponseEntity.status(HttpStatusCode.valueOf(ex.httpStatus()))
                .contentType(MediaType.APPLICATION_JSON)
                .body(responseBody);
    }

    /** 优先从 MDC 解析合法 {@code traceId}，缺失时回退请求属性 {@code traceId}。 */
    public static String resolveTraceId(HttpServletRequest request) {
        var fromMdc = TraceIds.sanitizeOrNull(MDC.get(TraceIds.MDC_TRACE_ID));
        if (fromMdc != null) {
            return fromMdc;
        }
        if (request != null) {
            Object traceAttr = request.getAttribute(TraceIds.MDC_TRACE_ID);
            if (traceAttr instanceof String attrValue) {
                return TraceIds.sanitizeOrNull(attrValue);
            }
        }
        return null;
    }
}
