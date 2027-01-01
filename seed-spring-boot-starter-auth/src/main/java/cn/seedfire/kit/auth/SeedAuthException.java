package cn.seedfire.kit.auth;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import cn.seedfire.kit.core.api.CommonErrorCodes;
import cn.seedfire.kit.core.api.SeedApiException;

/**
 * 认证与鉴权异常（继承 {@link SeedApiException}）。
 *
 * <p>Controller / AOP 层抛出时自动由 {@code starter-web} 最高优先级的 {@code SeedApiExceptionHandler}
 * （经 {@code SeedApiErrorRenderer}）渲染；Filter 层抛出时由 {@code SeedAuthErrorWriter}
 * 复用同一个 {@code SeedApiErrorRenderer} 写出完全一致的 JSON {@code ApiResponse}。
 *
 * @since 0.5.3
 */
public class SeedAuthException extends SeedApiException {

    private static final long serialVersionUID = 1L;

    public SeedAuthException(int httpStatus, String errorCode, String message, Object detail, Throwable cause) {
        super(httpStatus, errorCode, message, detail, cause);
    }

    /** 构造 401 {@code UNAUTHORIZED} 异常（响应 {@code data} 按需携带 {@code authDomain} 与 {@code loginUrl} 登录指引）。 */
    public static SeedAuthException unauthorized(String authDomain, String loginUrl, String message) {
        Map<String, String> loginHint = new LinkedHashMap<>(2);
        if (authDomain != null && !authDomain.isBlank()) {
            loginHint.put("authDomain", authDomain.strip());
        }
        if (loginUrl != null && !loginUrl.isBlank()) {
            loginHint.put("loginUrl", loginUrl.strip());
        }
        Object detail = loginHint.isEmpty() ? null : Collections.unmodifiableMap(loginHint);
        var safeMessage = (message == null || message.isBlank()) ? "Authentication required" : message;
        return new SeedAuthException(401, CommonErrorCodes.UNAUTHORIZED, safeMessage, detail, null);
    }

    /** 构造 403 {@code APP_FORBIDDEN} 异常（已登录但未开通目标 {@code appCode} 访问权限，前端不得清空全局登录态）。 */
    public static SeedAuthException appForbidden(String appCode) {
        Map<String, String> detail = (appCode == null || appCode.isBlank())
                ? null
                : Map.of("appCode", appCode.strip());
        var message = (appCode == null || appCode.isBlank())
                ? "Application access forbidden"
                : "No permission to access application: " + appCode.strip();
        return new SeedAuthException(403, CommonErrorCodes.APP_FORBIDDEN, message, detail, null);
    }

    /** 构造 403 {@code FORBIDDEN} 异常（无权执行当前细粒度操作）。 */
    public static SeedAuthException forbidden(String message) {
        var safeMessage = (message == null || message.isBlank()) ? "Access denied" : message;
        return new SeedAuthException(403, CommonErrorCodes.FORBIDDEN, safeMessage, null, null);
    }

    /** 构造 503 {@code AUTH_UNAVAILABLE} 异常（认证中心、权限中心或网关密钥服务不可用，fail-closed，屏蔽内部 detail）。 */
    public static SeedAuthException authUnavailable(String message, Throwable cause) {
        var safeMessage = (message == null || message.isBlank())
                ? "Authentication service temporarily unavailable"
                : message;
        return new SeedAuthException(503, CommonErrorCodes.AUTH_UNAVAILABLE, safeMessage, null, cause);
    }
}
