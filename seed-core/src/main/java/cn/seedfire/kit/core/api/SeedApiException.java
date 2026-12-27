package cn.seedfire.kit.core.api;

/**
 * 星火生态统一业务 API 异常基类（纯 JDK，零 Spring 依赖）。
 *
 * <p>携带标准 HTTP 错误状态码（400~599）、语义化错误码与可选的轻量明细载荷；
 * 业务项目可直接通过静态工厂方法抛出，也可继承扩展自身领域的专属错误码工厂。
 *
 * <p><b>安全约定</b>：
 * <ul>
 *   <li>{@link #getMessage()} 约定为对调用方安全可见的错误提示文案（包含 5xx 业务异常如 502/503）；</li>
 *   <li>{@link #detail()} 必须为可 JSON 序列化的轻量对象（如字段校验错误 Map、冲突键名），严禁塞入原始实体或敏感凭证；
 *       在 5xx 场景下全局异常处理器默认屏蔽 {@code detail}（响应 {@code data} 为 {@code null}），防止内部诊断信息外泄。</li>
 * </ul>
 */
public class SeedApiException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final int httpStatus;             // HTTP 错误状态码（400~599）
    private final String errorCode;           // 语义化业务错误码
    private final transient Object detail;    // 可选轻量错误明细（须可 JSON 序列化）

    public SeedApiException(int httpStatus, String errorCode, String message) {
        this(httpStatus, errorCode, message, null, null);
    }

    public SeedApiException(int httpStatus, String errorCode, String message, Object detail) {
        this(httpStatus, errorCode, message, detail, null);
    }

    /**
     * 构造业务 API 异常。
     *
     * @param httpStatus HTTP 状态码（须位于 400~599）
     * @param errorCode  语义化错误码（空白时回退为 {@link CommonErrorCodes#INTERNAL_ERROR}）
     * @param message    对调用方安全可见的错误提示文案
     * @param detail     可选轻量错误明细（可为 {@code null}；5xx 响应默认不外泄）
     * @param cause      可选根因异常
     * @throws IllegalArgumentException {@code httpStatus} 不在 400~599 闭区间时抛出
     */
    public SeedApiException(int httpStatus, String errorCode, String message, Object detail, Throwable cause) {
        super(message, cause);
        if (httpStatus < 400 || httpStatus > 599) {
            throw new IllegalArgumentException("httpStatus must be between 400 and 599: " + httpStatus);
        }
        this.httpStatus = httpStatus;
        this.errorCode = fallbackErrorCode(errorCode, CommonErrorCodes.INTERNAL_ERROR);
        this.detail = detail;
    }

    // ---------- 属性访问 ----------

    /** 返回对应的 HTTP 状态码（400~599）。 */
    public int httpStatus() {
        return this.httpStatus;
    }

    /** 返回语义化错误码。 */
    public String errorCode() {
        return this.errorCode;
    }

    /** 返回可选的轻量错误明细（可能为 {@code null}）。 */
    public Object detail() {
        return this.detail;
    }

    /** 判断当前异常是否属于 5xx 服务端错误。 */
    public boolean isServerError() {
        return this.httpStatus >= 500;
    }

    // ---------- 静态工厂方法 ----------

    /** 构造指定 HTTP 状态码与语义错误码的业务异常。 */
    public static SeedApiException of(int httpStatus, String errorCode, String message) {
        return new SeedApiException(httpStatus, errorCode, message);
    }

    /** 构造 400 参数校验错误。 */
    public static SeedApiException validation(String message) {
        return new SeedApiException(400, CommonErrorCodes.VALIDATION_ERROR, message);
    }

    /** 构造带轻量明细的 400 参数校验错误。 */
    public static SeedApiException validation(String message, Object detail) {
        return new SeedApiException(400, CommonErrorCodes.VALIDATION_ERROR, message, detail);
    }

    /** 构造 401 未认证错误。 */
    public static SeedApiException unauthorized(String message) {
        return new SeedApiException(401, CommonErrorCodes.UNAUTHORIZED, message);
    }

    /** 构造自定义语义码的 401 未认证错误（{@code errorCode} 为空白时回退为 {@link CommonErrorCodes#UNAUTHORIZED}）。 */
    public static SeedApiException unauthorized(String errorCode, String message) {
        return new SeedApiException(401, fallbackErrorCode(errorCode, CommonErrorCodes.UNAUTHORIZED), message);
    }

    /** 构造 403 禁止访问错误。 */
    public static SeedApiException forbidden(String message) {
        return new SeedApiException(403, CommonErrorCodes.FORBIDDEN, message);
    }

    /** 构造自定义语义码的 403 禁止访问错误（{@code errorCode} 为空白时回退为 {@link CommonErrorCodes#FORBIDDEN}）。 */
    public static SeedApiException forbidden(String errorCode, String message) {
        return new SeedApiException(403, fallbackErrorCode(errorCode, CommonErrorCodes.FORBIDDEN), message);
    }

    /** 构造 404 资源不存在错误。 */
    public static SeedApiException notFound(String message) {
        return new SeedApiException(404, CommonErrorCodes.NOT_FOUND, message);
    }

    /** 构造 409 状态或资源冲突错误（{@code errorCode} 为空白时回退为 {@link CommonErrorCodes#CONFLICT}）。 */
    public static SeedApiException conflict(String errorCode, String message, Object detail) {
        return new SeedApiException(409, fallbackErrorCode(errorCode, CommonErrorCodes.CONFLICT), message, detail);
    }

    /** 构造 409 唯一键重复错误。 */
    public static SeedApiException duplicateKey(String message) {
        return new SeedApiException(409, CommonErrorCodes.DUPLICATE_KEY, message);
    }

    /** 构造带明细的 409 唯一键重复错误。 */
    public static SeedApiException duplicateKey(String message, Object detail) {
        return new SeedApiException(409, CommonErrorCodes.DUPLICATE_KEY, message, detail);
    }

    /** 构造 413 请求体超限错误。 */
    public static SeedApiException payloadTooLarge(String message) {
        return new SeedApiException(413, CommonErrorCodes.PAYLOAD_TOO_LARGE, message);
    }

    /** 构造 429 限流或频率受限错误。 */
    public static SeedApiException tooManyRequests(String message) {
        return new SeedApiException(429, CommonErrorCodes.TOO_MANY_REQUESTS, message);
    }

    /** 构造自定义语义码与明细的 429 错误（{@code errorCode} 为空白时回退为 {@link CommonErrorCodes#TOO_MANY_REQUESTS}）。 */
    public static SeedApiException tooManyRequests(String errorCode, String message, Object detail) {
        return new SeedApiException(429, fallbackErrorCode(errorCode, CommonErrorCodes.TOO_MANY_REQUESTS), message, detail);
    }

    /** 构造 500 内部错误（{@code message} 须为对调用方安全的提示文案）。 */
    public static SeedApiException internalError(String message, Throwable cause) {
        return new SeedApiException(500, CommonErrorCodes.INTERNAL_ERROR, message, null, cause);
    }

    /** 构造 503 服务暂不可用错误（{@code message} 须为对调用方安全的提示文案）。 */
    public static SeedApiException serviceUnavailable(String message) {
        return new SeedApiException(503, CommonErrorCodes.SERVICE_UNAVAILABLE, message);
    }

    /** 构造带根因的 503 服务暂不可用错误（{@code cause} 可为 {@code null}；{@code message} 须为对调用方安全的提示文案）。 */
    public static SeedApiException serviceUnavailable(String message, Throwable cause) {
        return new SeedApiException(503, CommonErrorCodes.SERVICE_UNAVAILABLE, message, null, cause);
    }

    /**
     * 构造自定义语义码与根因的 503 服务暂不可用错误（{@code errorCode} 为空白时回退为
     * {@link CommonErrorCodes#SERVICE_UNAVAILABLE}；{@code cause} 可为 {@code null}）。
     */
    public static SeedApiException serviceUnavailable(String errorCode, String message, Throwable cause) {
        return new SeedApiException(
                503,
                fallbackErrorCode(errorCode, CommonErrorCodes.SERVICE_UNAVAILABLE),
                message,
                null,
                cause);
    }

    private static String fallbackErrorCode(String errorCode, String defaultCode) {
        return (errorCode == null || errorCode.isBlank()) ? defaultCode : errorCode.strip();
    }
}
