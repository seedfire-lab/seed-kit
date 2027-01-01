package cn.seedfire.kit.auth.internal;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;

import cn.seedfire.kit.core.api.SeedApiException;
import cn.seedfire.kit.web.exception.SeedApiErrorRenderer;
import tools.jackson.databind.json.JsonMapper;

/**
 * Servlet Filter 层标准错误响应写出器。
 *
 * <p>复用 {@link SeedApiErrorRenderer}，确保 Filter 层与 MVC/AOP 层输出完全一致的
 * 5 字段 JSON {@code ApiResponse}（含 5xx {@code detail} 屏蔽与 {@code traceId} 回填），
 * 并正确处理 {@code HEAD} 请求与已提交响应。
 *
 * @since 0.5.3
 */
public final class SeedAuthErrorWriter {

    private static final Logger log = LoggerFactory.getLogger(SeedAuthErrorWriter.class);

    private final SeedApiErrorRenderer errorRenderer;    // 与 MVC 共享的统一 SeedApiException 渲染器
    private final JsonMapper jsonMapper;                 // Jackson 3 JSON 序列化器

    public SeedAuthErrorWriter(SeedApiErrorRenderer errorRenderer, JsonMapper jsonMapper) {
        this.errorRenderer = errorRenderer == null ? new SeedApiErrorRenderer(null) : errorRenderer;
        this.jsonMapper = jsonMapper == null ? JsonMapper.builder().build() : jsonMapper;
    }

    /** 将 {@link SeedApiException} 写出为 UTF-8 JSON 响应（已提交响应仅打日志不重复写，{@code HEAD} 不写响应体）。 */
    public void write(HttpServletRequest request, HttpServletResponse response, SeedApiException ex) throws IOException {
        var responseBody = this.errorRenderer.renderBody(ex, request);
        if (response.isCommitted()) {
            log.warn("[SEED_AUTH_WRITE_SKIPPED] Response already committed for status={} code={} traceId={}",
                    ex.httpStatus(), ex.errorCode(), responseBody.traceId());
            return;
        }

        response.setStatus(ex.httpStatus());
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        if (request != null && "HEAD".equalsIgnoreCase(request.getMethod())) {
            return;
        }

        byte[] jsonBytes = this.jsonMapper.writeValueAsBytes(responseBody);
        response.setContentLength(jsonBytes.length);
        response.getOutputStream().write(jsonBytes);
    }
}
