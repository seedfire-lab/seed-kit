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
        if (parameter.hasParameterAnnotation(CurrentUser.class)) {
            return isUserPrincipalParameter(parameter);
        }
        if (parameter.hasParameterAnnotation(CurrentAdmin.class)) {
            return SeedAdminPrincipal.class.isAssignableFrom(parameter.getParameterType());
        }
        return false;
    }

    @Override
    public Object resolveArgument(MethodParameter parameter,
                                  ModelAndViewContainer mavContainer,
                                  NativeWebRequest webRequest,
                                  WebDataBinderFactory binderFactory) {
        var currentUserAnnotation = parameter.getParameterAnnotation(CurrentUser.class);
        if (currentUserAnnotation != null) {
            return resolveCurrentUser(parameter, currentUserAnnotation);
        }
        return SeedAuthContext.currentAdmin()
                .orElseThrow(() -> SeedAuthException.unauthorized(
                        "ADMIN", this.properties.getAdminLoginUrl(), "Admin authentication required"));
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

    private static boolean isUserPrincipalParameter(MethodParameter parameter) {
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
}
