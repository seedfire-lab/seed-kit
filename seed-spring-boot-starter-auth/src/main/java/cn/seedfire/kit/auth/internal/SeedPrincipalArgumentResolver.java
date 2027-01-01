package cn.seedfire.kit.auth.internal;

import java.lang.reflect.ParameterizedType;
import java.lang.reflect.Type;
import java.util.Optional;

import org.springframework.core.MethodParameter;
import org.springframework.web.bind.support.WebDataBinderFactory;
import org.springframework.web.context.request.NativeWebRequest;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.method.support.ModelAndViewContainer;

import cn.seedfire.kit.auth.CurrentAdmin;
import cn.seedfire.kit.auth.CurrentUser;
import cn.seedfire.kit.auth.SeedAdminPrincipal;
import cn.seedfire.kit.auth.SeedAuthContext;
import cn.seedfire.kit.auth.SeedAuthException;
import cn.seedfire.kit.auth.SeedAuthProperties;
import cn.seedfire.kit.auth.SeedUserPrincipal;

/**
 * Spring MVC 参数解析器：支持 {@link CurrentUser}（含 {@code Optional<SeedUserPrincipal>}）与 {@link CurrentAdmin}。
 *
 * @since 0.5.3
 */
public final class SeedPrincipalArgumentResolver implements HandlerMethodArgumentResolver {

    private final SeedAuthProperties properties;    // 认证配置属性（用于 401 loginUrl 指引）

    public SeedPrincipalArgumentResolver(SeedAuthProperties properties) {
        this.properties = properties;
    }

    @Override
    public boolean supportsParameter(MethodParameter parameter) {
        // 只要标注 @CurrentUser 或 @CurrentAdmin 即由本解析器接管，避免类型错配时静默回退到请求参数绑定
        return parameter.hasParameterAnnotation(CurrentUser.class)
                || parameter.hasParameterAnnotation(CurrentAdmin.class);
    }

    @Override
    public Object resolveArgument(MethodParameter parameter,
                                  ModelAndViewContainer mavContainer,
                                  NativeWebRequest webRequest,
                                  WebDataBinderFactory binderFactory) {
        var currentUserAnnotation = parameter.getParameterAnnotation(CurrentUser.class);
        var currentAdminAnnotation = parameter.getParameterAnnotation(CurrentAdmin.class);
        if (currentUserAnnotation != null && currentAdminAnnotation != null) {
            throw new IllegalStateException(
                    "Parameter cannot be annotated with both @CurrentUser and @CurrentAdmin: " + parameter);
        }
        if (currentUserAnnotation != null) {
            if (!isSupportedUserParameterType(parameter)) {
                throw new IllegalStateException(
                        "@CurrentUser parameter type must be SeedUserPrincipal or Optional<SeedUserPrincipal>, actual: "
                                + parameter.getGenericParameterType());
            }
            return resolveCurrentUser(parameter, currentUserAnnotation);
        }
        if (!isSupportedAdminParameterType(parameter)) {
            throw new IllegalStateException(
                    "@CurrentAdmin parameter type must be SeedAdminPrincipal, actual: "
                            + parameter.getGenericParameterType());
        }
        return SeedAuthContext.currentAdmin()
                .orElseThrow(() -> SeedAuthException.unauthorized(
                        "ADMIN", this.properties.getAdminLoginUrl(), "Admin authentication required"));
    }

    /** 判断参数类型是否为 {@link CurrentUser} 支持的 {@code SeedUserPrincipal} 或 {@code Optional<SeedUserPrincipal>}。 */
    static boolean isSupportedUserParameterType(MethodParameter parameter) {
        Class<?> paramType = parameter.getParameterType();
        if (SeedUserPrincipal.class.isAssignableFrom(paramType)) {
            return true;
        }
        if (paramType == Optional.class) {
            Type genericType = parameter.getGenericParameterType();
            if (genericType instanceof ParameterizedType parameterizedType) {
                Type[] args = parameterizedType.getActualTypeArguments();
                return args.length == 1 && args[0] == SeedUserPrincipal.class;
            }
        }
        return false;
    }

    /** 判断参数类型是否为 {@link CurrentAdmin} 支持的 {@code SeedAdminPrincipal}。 */
    static boolean isSupportedAdminParameterType(MethodParameter parameter) {
        return SeedAdminPrincipal.class.isAssignableFrom(parameter.getParameterType());
    }

    private Object resolveCurrentUser(MethodParameter parameter, CurrentUser annotation) {
        Optional<SeedUserPrincipal> userOpt = SeedAuthContext.currentUser();
        if (parameter.getParameterType() == Optional.class) {
            if (annotation.required() && userOpt.isEmpty()) {
                throw SeedAuthException.unauthorized(
                        "USER", this.properties.getCLoginUrl(), "User authentication required");
            }
            return userOpt;
        }
        if (userOpt.isPresent()) {
            return userOpt.get();
        }
        if (annotation.required()) {
            throw SeedAuthException.unauthorized(
                    "USER", this.properties.getCLoginUrl(), "User authentication required");
        }
        return null;
    }
}
