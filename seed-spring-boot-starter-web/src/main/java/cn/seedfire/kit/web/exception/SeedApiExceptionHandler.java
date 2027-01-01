package cn.seedfire.kit.web.exception;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import cn.seedfire.kit.core.api.ApiResponse;
import cn.seedfire.kit.core.api.SeedApiException;

/**
 * 专用于 {@link SeedApiException} 的高优先级全局异常处理器。
 *
 * <p>标注 {@link Ordered#HIGHEST_PRECEDENCE} 且<b>仅声明 {@link SeedApiException} 处理器</b>：
 * 在星火双层 Advice 范式下，业务项目通常会在高优先级 {@link RestControllerAdvice}
 * （如 {@code @Order(Ordered.HIGHEST_PRECEDENCE + 10)}）中拦截 {@code DataAccessException} 处理数据库约束冲突。
 * 由于 Spring MVC {@code ExceptionHandlerExceptionResolver} 在单个 Advice 内部会遍历 {@code ex.getCause()} 异常链，
 * 若 {@link SeedApiException} 留在低优先级兜底处理器，业务把 Redis {@code DataAccessException} 包装为
 * {@code SeedApiException.serviceUnavailable(..., cause)} 抛出时，会被业务 Advice 顺着 cause 链劫持退化为 500。
 *
 * <p>将 {@link SeedApiException} 独立至最高优先级后：
 * <ul>
 *   <li>已显式包装为 {@link SeedApiException} 的异常（含 503 Redis 故障）优先由本处理器按其声明状态码与语义码输出；</li>
 *   <li>未被包装的原始业务/持久层异常（如裸 {@code DataAccessException}）不会命中本处理器，照常落入业务高优先级 Advice；</li>
 *   <li>其余标准 MVC 4xx、参数校验与未预期异常仍由低优先级 {@link SeedWebExceptionHandler} 统一兜底。</li>
 * </ul>
 */
@RestControllerAdvice
@Order(Ordered.HIGHEST_PRECEDENCE)
public class SeedApiExceptionHandler {

    private final SeedApiErrorRenderer errorRenderer;    // 统一 SeedApiException 渲染器

    public SeedApiExceptionHandler(SeedWebExceptionProperties properties) {
        this(new SeedApiErrorRenderer(properties));
    }

    public SeedApiExceptionHandler(SeedApiErrorRenderer errorRenderer) {
        this.errorRenderer = errorRenderer == null
                ? new SeedApiErrorRenderer(new SeedWebExceptionProperties())
                : errorRenderer;
    }

    @ExceptionHandler(SeedApiException.class)
    public ResponseEntity<ApiResponse<Object>> handleSeedApiException(SeedApiException ex,
                                                                      HttpServletRequest request) {
        return this.errorRenderer.renderResponseEntity(ex, request);
    }
}
