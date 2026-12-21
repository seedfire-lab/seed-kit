package cn.seedfire.kit.core.api;

import java.time.Instant;

/**
 * 星火生态统一 REST API 响应信封（纯 JDK 不可变记录，零第三方依赖）。
 *
 * <p>JSON 序列化严格固定输出 5 个顶层字段：{@code code}、{@code message}、{@code data}、
 * {@code traceId}、{@code timestamp}（包含 {@code null} 值）。
 * 辅助判断方法命名为 {@link #success()} 而非 {@code isOk()}，避免 Jackson 将其误序列化为额外字段。
 *
 * @param code      语义化状态码（成功固定为 {@link CommonErrorCodes#OK}）
 * @param message   面向调用方的简明提示文案（默认成功文案为 {@code "OK"}）
 * @param data      业务数据载荷（可为 {@code null}；错误场景可承载字段校验错误等轻量明细）
 * @param traceId   全链路追踪 ID（可为 {@code null}；Servlet 场景可由响应增强自动补齐）
 * @param timestamp 响应生成时间戳（UTC {@link Instant}）
 * @param <T>       业务载荷类型
 */
public record ApiResponse<T>(
        String code,
        String message,
        T data,
        String traceId,
        Instant timestamp
) {

    /** 默认成功提示文案。 */
    public static final String DEFAULT_OK_MESSAGE = CommonErrorCodes.OK;

    /** 判断当前响应是否表示成功（非 JavaBean getter 命名，不参与 JSON 序列化）。 */
    public boolean success() {
        return CommonErrorCodes.OK.equals(this.code);
    }

    /** 构造无数据载荷的成功响应（{@code traceId} 为 {@code null}，可由 Web 层自动补齐）。 */
    public static ApiResponse<Void> ok() {
        return new ApiResponse<>(CommonErrorCodes.OK, DEFAULT_OK_MESSAGE, null, null, Instant.now());
    }

    /** 构造带数据载荷的成功响应（{@code traceId} 为 {@code null}，可由 Web 层自动补齐）。 */
    public static <T> ApiResponse<T> ok(T data) {
        return new ApiResponse<>(CommonErrorCodes.OK, DEFAULT_OK_MESSAGE, data, null, Instant.now());
    }

    /** 构造带数据载荷与显式 {@code traceId} 的成功响应。 */
    public static <T> ApiResponse<T> ok(T data, String traceId) {
        return new ApiResponse<>(CommonErrorCodes.OK, DEFAULT_OK_MESSAGE, data, traceId, Instant.now());
    }

    /** 构造自定义提示文案的成功响应。 */
    public static <T> ApiResponse<T> ok(String message, T data, String traceId) {
        return new ApiResponse<>(CommonErrorCodes.OK, message, data, traceId, Instant.now());
    }

    /**
     * 构造自定义提示文案、无数据载荷的成功响应（{@code traceId} 为 {@code null}，可由 Web 层自动补齐）。
     *
     * @param message 面向调用方的提示文案
     * @return 成功响应信封
     */
    public static ApiResponse<Void> okWithMessage(String message) {
        return new ApiResponse<>(CommonErrorCodes.OK, message, null, null, Instant.now());
    }

    /**
     * 构造自定义提示文案与数据载荷的成功响应（{@code traceId} 为 {@code null}，可由 Web 层自动补齐）。
     *
     * <p>与 {@link #ok(Object, String)} 区分命名，避免载荷为 {@link String} 时产生重载歧义。
     *
     * @param message 面向调用方的提示文案
     * @param data    业务数据载荷（可为 {@code null}）
     * @param <T>     业务载荷类型
     * @return 成功响应信封
     */
    public static <T> ApiResponse<T> okWithMessage(String message, T data) {
        return new ApiResponse<>(CommonErrorCodes.OK, message, data, null, Instant.now());
    }

    /** 构造无明细载荷的错误响应。 */
    public static <T> ApiResponse<T> error(String code, String message, String traceId) {
        return new ApiResponse<>(code, message, null, traceId, Instant.now());
    }

    /** 构造带可选轻量明细（如字段校验错误 Map）的错误响应。 */
    public static <T> ApiResponse<T> error(String code, String message, T data, String traceId) {
        return new ApiResponse<>(code, message, data, traceId, Instant.now());
    }

    /** 返回填充指定 {@code traceId} 后的新响应副本。 */
    public ApiResponse<T> withTraceId(String newTraceId) {
        return new ApiResponse<>(this.code, this.message, this.data, newTraceId, this.timestamp);
    }

    /** 返回填充指定 {@code traceId} 与 {@code timestamp} 后的新响应副本。 */
    public ApiResponse<T> withTraceIdAndTimestamp(String newTraceId, Instant newTimestamp) {
        return new ApiResponse<>(this.code, this.message, this.data, newTraceId, newTimestamp);
    }
}
