package cn.seedfire.kit.web.exception;

import java.util.LinkedHashMap;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.beans.TypeMismatchException;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.MessageSourceResolvable;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.validation.BindException;
import org.springframework.validation.FieldError;
import org.springframework.validation.method.ParameterValidationResult;
import org.springframework.web.HttpMediaTypeNotAcceptableException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.ServletRequestBindingException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.multipart.support.MissingServletRequestPartException;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

import cn.seedfire.kit.core.api.ApiResponse;
import cn.seedfire.kit.core.api.CommonErrorCodes;
import cn.seedfire.kit.core.api.SeedApiException;
import cn.seedfire.kit.core.crypto.CryptoException;
import cn.seedfire.kit.core.trace.TraceIds;

/**
 * Servlet（Spring MVC）全生态兜底全局异常处理器。
 *
 * <p>标注 {@link Ordered#LOWEST_PRECEDENCE}，与最高优先级的 {@link SeedApiExceptionHandler} 协作：
 * <ul>
 *   <li>{@link SeedApiException} 在自动装配环境下优先由 {@link SeedApiExceptionHandler}（{@link Ordered#HIGHEST_PRECEDENCE}）
 *       拦截，防止业务高优先级 Advice 遍历 {@code cause} 链劫持 503 等包装异常（本类同时保留 {@link #handleSeedApiException}
 *       方法以兼容独立实例化使用）；</li>
 *   <li>业务项目自定义的 {@link RestControllerAdvice}（如处理数据库唯一约束或领域专属异常）应显式标注更高优先级
 *       （如 {@code @Order(Ordered.HIGHEST_PRECEDENCE + 10)}），业务未拦截的异常平滑回落至本处理器统一收敛为 {@link ApiResponse}。</li>
 * </ul>
 *
 * <p><b>作用范围</b>：仅覆盖 {@code DispatcherServlet} 内 Handler 抛出的异常，不覆盖 Servlet Filter、
 * Spring Security 认证鉴权拒绝或容器级 {@code /error} 转发；所有错误响应均显式声明
 * {@code Content-Type: application/json}。
 */
@RestControllerAdvice
@Order(Ordered.LOWEST_PRECEDENCE)
public class SeedWebExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(SeedWebExceptionHandler.class);
    private static final String DEFAULT_VALIDATION_MESSAGE = "Validation failed";    // 默认参数校验失败文案

    private final SeedWebExceptionProperties properties;                          // 全局异常处理配置属性
    private final ConstraintViolationExtractor constraintViolationExtractor;      // 可选 Bean Validation 约束违例提取器

    public SeedWebExceptionHandler(SeedWebExceptionProperties properties,
                                   ObjectProvider<ConstraintViolationExtractor> extractorProvider) {
        this.properties = properties;
        this.constraintViolationExtractor = extractorProvider == null ? null : extractorProvider.getIfAvailable();
    }

    @ExceptionHandler(SeedApiException.class)
    public ResponseEntity<ApiResponse<Object>> handleSeedApiException(SeedApiException ex,
                                                                      HttpServletRequest request) {
        return renderSeedApiException(ex, request, this.properties);
    }

    static ResponseEntity<ApiResponse<Object>> renderSeedApiException(SeedApiException ex,
                                                                      HttpServletRequest request,
                                                                      SeedWebExceptionProperties properties) {
        var traceId = resolveTraceId(request);
        if (ex.isServerError()) {
            log.error("[API_ERR] traceId={} status={} code={} message={}",
                    traceId, ex.httpStatus(), ex.errorCode(), ex.getMessage(), ex);
        } else {
            log.warn("[API_WARN] traceId={} status={} code={} message={}",
                    traceId, ex.httpStatus(), ex.errorCode(), ex.getMessage());
        }
        var message = (ex.getMessage() == null || ex.getMessage().isBlank())
                ? (ex.isServerError() ? properties.getDefaultInternalErrorMessage() : ex.errorCode())
                : ex.getMessage();
        Object data = ex.isServerError() ? null : ex.detail();
        return jsonResponse(HttpStatusCode.valueOf(ex.httpStatus()), ex.errorCode(), message, data, traceId);
    }

    @ExceptionHandler({ MethodArgumentNotValidException.class, BindException.class })
    public ResponseEntity<ApiResponse<Object>> handleBindException(BindException ex,
                                                                   HttpServletRequest request) {
        var traceId = resolveTraceId(request);
        Map<String, String> fieldErrors = new LinkedHashMap<>();
        for (FieldError fieldError : ex.getBindingResult().getFieldErrors()) {
            var errorMessage = fieldError.getDefaultMessage() == null
                    ? DEFAULT_VALIDATION_MESSAGE
                    : fieldError.getDefaultMessage();
            fieldErrors.putIfAbsent(fieldError.getField(), errorMessage);
        }
        return buildValidationErrorResponse(fieldErrors, traceId, "[API_VALIDATION]");
    }

    @ExceptionHandler(HandlerMethodValidationException.class)
    public ResponseEntity<ApiResponse<Object>> handleMethodValidation(HandlerMethodValidationException ex,
                                                                      HttpServletRequest request) {
        var traceId = resolveTraceId(request);
        Map<String, String> fieldErrors = new LinkedHashMap<>();
        for (ParameterValidationResult validationResult : ex.getParameterValidationResults()) {
            var paramName = validationResult.getMethodParameter().getParameterName();
            var fallbackKey = (paramName == null || paramName.isBlank())
                    ? "arg" + validationResult.getMethodParameter().getParameterIndex()
                    : paramName;
            for (MessageSourceResolvable error : validationResult.getResolvableErrors()) {
                var fieldKey = (error instanceof FieldError fieldError) ? fieldError.getField() : fallbackKey;
                var errorMessage = error.getDefaultMessage() == null
                        ? DEFAULT_VALIDATION_MESSAGE
                        : error.getDefaultMessage();
                fieldErrors.putIfAbsent(fieldKey, errorMessage);
            }
        }
        return buildValidationErrorResponse(fieldErrors, traceId, "[API_VALIDATION]");
    }

    @ExceptionHandler({
            HttpMessageNotReadableException.class,
            TypeMismatchException.class,
            ServletRequestBindingException.class,
            MissingServletRequestPartException.class
    })
    public ResponseEntity<ApiResponse<Object>> handleBadRequest(Exception ex, HttpServletRequest request) {
        var traceId = resolveTraceId(request);
        log.warn("[API_BAD_REQ] traceId={} ex={}", traceId, ex.getMessage());
        return jsonResponse(HttpStatus.BAD_REQUEST, CommonErrorCodes.VALIDATION_ERROR,
                "Invalid request format or parameter type", null, traceId);
    }

    @ExceptionHandler(NoResourceFoundException.class)
    public ResponseEntity<ApiResponse<Object>> handleNoResource(NoResourceFoundException ex,
                                                                HttpServletRequest request) {
        var traceId = resolveTraceId(request);
        log.debug("[API_NOT_FOUND] traceId={} path={}", traceId, request.getRequestURI());
        return jsonResponse(HttpStatus.NOT_FOUND, CommonErrorCodes.NOT_FOUND, "Resource not found", null, traceId);
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<ApiResponse<Object>> handleMethodNotAllowed(HttpRequestMethodNotSupportedException ex,
                                                                      HttpServletRequest request) {
        var traceId = resolveTraceId(request);
        log.debug("[API_METHOD_NOT_ALLOWED] traceId={} method={}", traceId, ex.getMethod());
        return jsonResponse(HttpStatus.METHOD_NOT_ALLOWED, CommonErrorCodes.METHOD_NOT_ALLOWED,
                "Request method not supported: " + ex.getMethod(), null, traceId);
    }

    @ExceptionHandler(HttpMediaTypeNotAcceptableException.class)
    public ResponseEntity<ApiResponse<Object>> handleNotAcceptable(HttpMediaTypeNotAcceptableException ex,
                                                                   HttpServletRequest request) {
        var traceId = resolveTraceId(request);
        log.debug("[API_NOT_ACCEPTABLE] traceId={} ex={}", traceId, ex.getMessage());
        return jsonResponse(HttpStatus.NOT_ACCEPTABLE, CommonErrorCodes.NOT_ACCEPTABLE,
                "Requested media type is not acceptable", null, traceId);
    }

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    public ResponseEntity<ApiResponse<Object>> handlePayloadTooLarge(MaxUploadSizeExceededException ex,
                                                                     HttpServletRequest request) {
        var traceId = resolveTraceId(request);
        log.warn("[API_PAYLOAD_TOO_LARGE] traceId={} ex={}", traceId, ex.getMessage());
        return jsonResponse(HttpStatus.CONTENT_TOO_LARGE, CommonErrorCodes.PAYLOAD_TOO_LARGE,
                "Request payload exceeds maximum allowed size", null, traceId);
    }

    @ExceptionHandler(HttpMediaTypeNotSupportedException.class)
    public ResponseEntity<ApiResponse<Object>> handleUnsupportedMediaType(HttpMediaTypeNotSupportedException ex,
                                                                          HttpServletRequest request) {
        var traceId = resolveTraceId(request);
        log.debug("[API_UNSUPPORTED_MEDIA] traceId={} contentType={}", traceId, ex.getContentType());
        return jsonResponse(HttpStatus.UNSUPPORTED_MEDIA_TYPE, CommonErrorCodes.UNSUPPORTED_MEDIA_TYPE,
                "Unsupported content type", null, traceId);
    }

    @ExceptionHandler(ResponseStatusException.class)
    public ResponseEntity<ApiResponse<Object>> handleResponseStatus(ResponseStatusException ex,
                                                                    HttpServletRequest request) {
        var traceId = resolveTraceId(request);
        HttpStatusCode statusCode = ex.getStatusCode();
        int statusValue = statusCode.value();
        var errorCode = mapStatusToErrorCode(statusValue);

        if (statusCode.is5xxServerError()) {
            log.error("[API_STATUS_ERR] traceId={} status={} code={} reason={}",
                    traceId, statusValue, errorCode, ex.getReason(), ex);
            return jsonResponse(statusCode, errorCode, this.properties.getDefaultInternalErrorMessage(), null, traceId);
        }

        if (isQuietClientStatus(statusValue)) {
            log.debug("[API_STATUS_4XX] traceId={} status={} code={} reason={}",
                    traceId, statusValue, errorCode, ex.getReason());
        } else {
            log.warn("[API_STATUS_4XX] traceId={} status={} code={} reason={}",
                    traceId, statusValue, errorCode, ex.getReason());
        }
        var message = resolveClientStatusMessage(ex.getReason(), statusValue, errorCode);
        return jsonResponse(statusCode, errorCode, message, null, traceId);
    }

    @ExceptionHandler(CryptoException.class)
    public ResponseEntity<ApiResponse<Object>> handleCryptoException(CryptoException ex,
                                                                     HttpServletRequest request) {
        var traceId = resolveTraceId(request);
        log.error("[API_CRYPTO_ERR] traceId={} reason={} path={}",
                traceId, ex.reason(), request.getRequestURI(), ex);
        return jsonResponse(HttpStatus.INTERNAL_SERVER_ERROR, CommonErrorCodes.CRYPTO_ERROR,
                this.properties.getDefaultInternalErrorMessage(), null, traceId);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ApiResponse<Object>> handleUnexpected(Exception ex, HttpServletRequest request) {
        var traceId = resolveTraceId(request);
        if (this.constraintViolationExtractor != null) {
            Map<String, String> violations = this.constraintViolationExtractor.extract(ex);
            if (violations != null) {
                return buildValidationErrorResponse(violations, traceId, "[API_CONSTRAINT]");
            }
        }
        log.error("[API_UNEXPECTED] traceId={} path={}", traceId, request.getRequestURI(), ex);
        return jsonResponse(HttpStatus.INTERNAL_SERVER_ERROR, CommonErrorCodes.INTERNAL_ERROR,
                this.properties.getDefaultInternalErrorMessage(), null, traceId);
    }

    // ---------- 内部响应构造与状态码映射 ----------

    private ResponseEntity<ApiResponse<Object>> buildValidationErrorResponse(Map<String, String> fieldErrors,
                                                                             String traceId,
                                                                             String logTag) {
        var firstMessage = fieldErrors.values().stream().findFirst().orElse(DEFAULT_VALIDATION_MESSAGE);
        log.warn("{} traceId={} message={}", logTag, traceId, firstMessage);
        Object data = (this.properties.isIncludeValidationDetails() && !fieldErrors.isEmpty()) ? fieldErrors : null;
        return jsonResponse(HttpStatus.BAD_REQUEST, CommonErrorCodes.VALIDATION_ERROR, firstMessage, data, traceId);
    }

    private static ResponseEntity<ApiResponse<Object>> jsonResponse(HttpStatusCode status,
                                                                    String code,
                                                                    String message,
                                                                    Object data,
                                                                    String traceId) {
        return ResponseEntity.status(status)
                .contentType(MediaType.APPLICATION_JSON)
                .body(ApiResponse.error(code, message, data, traceId));
    }

    private static String resolveTraceId(HttpServletRequest request) {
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

    private static boolean isQuietClientStatus(int statusValue) {
        return statusValue == 404 || statusValue == 405 || statusValue == 406 || statusValue == 415;
    }

    private static String resolveClientStatusMessage(String reason, int statusValue, String fallbackErrorCode) {
        if (reason != null && !reason.isBlank()) {
            return reason;
        }
        HttpStatus resolvedStatus = HttpStatus.resolve(statusValue);
        return resolvedStatus != null ? resolvedStatus.getReasonPhrase() : fallbackErrorCode;
    }

    private static String mapStatusToErrorCode(int status) {
        return switch (status) {
            case 400 -> CommonErrorCodes.VALIDATION_ERROR;
            case 401 -> CommonErrorCodes.UNAUTHORIZED;
            case 403 -> CommonErrorCodes.FORBIDDEN;
            case 404 -> CommonErrorCodes.NOT_FOUND;
            case 405 -> CommonErrorCodes.METHOD_NOT_ALLOWED;
            case 406 -> CommonErrorCodes.NOT_ACCEPTABLE;
            case 409 -> CommonErrorCodes.CONFLICT;
            case 413 -> CommonErrorCodes.PAYLOAD_TOO_LARGE;
            case 415 -> CommonErrorCodes.UNSUPPORTED_MEDIA_TYPE;
            case 429 -> CommonErrorCodes.TOO_MANY_REQUESTS;
            case 503 -> CommonErrorCodes.SERVICE_UNAVAILABLE;
            default -> (status >= 500) ? CommonErrorCodes.INTERNAL_ERROR : CommonErrorCodes.VALIDATION_ERROR;
        };
    }
}
