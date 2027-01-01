package cn.seedfire.kit.auth.internal;

import java.lang.reflect.Method;
import java.util.concurrent.ConcurrentHashMap;

import org.aopalliance.intercept.MethodInterceptor;
import org.aopalliance.intercept.MethodInvocation;
import org.springframework.aop.framework.AopProxyUtils;
import org.springframework.aop.support.AopUtils;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.util.ClassUtils;

import cn.seedfire.kit.auth.RequiresPermission;
import cn.seedfire.kit.auth.RequiresPermission.MatchMode;
import cn.seedfire.kit.auth.SeedAdminPrincipal;
import cn.seedfire.kit.auth.SeedAuthContext;
import cn.seedfire.kit.auth.SeedAuthException;

/**
 * 声明式 {@link RequiresPermission} 零 AspectJ 原生 Spring AOP 拦截器。
 *
 * <p>同时检查目标类级别与具体方法级别的 {@link RequiresPermission} 注解，
 * 两者均存在时执行 AND 合并校验（先校验类级别，再校验方法级别）。
 *
 * @since 0.5.3
 */
public final class RequiresPermissionInterceptor implements MethodInterceptor {

    private final String adminLoginUrl;                                                    // B 端 401 登录跳转地址
    private final ConcurrentHashMap<MethodClassKey, PermissionSpec> cache =
            new ConcurrentHashMap<>();                                                     // (Method, userClass) 注解元数据缓存

    public RequiresPermissionInterceptor(String adminLoginUrl) {
        this.adminLoginUrl = adminLoginUrl == null ? "/admin/login" : adminLoginUrl.strip();
    }

    /** 供 {@code StaticMethodMatcherPointcut} 判断目标方法或其所属类是否标注 {@link RequiresPermission}。 */
    public boolean matches(Method method, Class<?> targetClass) {
        return resolveSpec(method, targetClass).matched();
    }

    @Override
    public Object invoke(MethodInvocation invocation) throws Throwable {
        Class<?> targetClass = invocation.getThis() != null
                ? AopProxyUtils.ultimateTargetClass(invocation.getThis())
                : invocation.getMethod().getDeclaringClass();
        var spec = resolveSpec(invocation.getMethod(), targetClass);
        if (!spec.matched()) {
            return invocation.proceed();
        }

        SeedAdminPrincipal adminPrincipal = SeedAuthContext.currentAdmin()
                .orElseThrow(() -> SeedAuthException.unauthorized(
                        "ADMIN", this.adminLoginUrl, "Admin authentication required"));

        // 类级别与方法级别同时存在时采用 AND 合并
        if (spec.classRequirement() != null && !satisfies(adminPrincipal, spec.classRequirement())) {
            throw SeedAuthException.forbidden("Missing required permission");
        }
        if (spec.methodRequirement() != null && !satisfies(adminPrincipal, spec.methodRequirement())) {
            throw SeedAuthException.forbidden("Missing required permission");
        }
        return invocation.proceed();
    }

    private PermissionSpec resolveSpec(Method method, Class<?> targetClass) {
        if (method.getDeclaringClass() == Object.class || method.isSynthetic() || method.isBridge()) {
            return PermissionSpec.UNMATCHED;
        }
        Class<?> userClass = targetClass != null
                ? ClassUtils.getUserClass(targetClass)
                : method.getDeclaringClass();
        var key = new MethodClassKey(method, userClass);
        return this.cache.computeIfAbsent(key, this::doResolve);
    }

    private PermissionSpec doResolve(MethodClassKey key) {
        Method specificMethod = AopUtils.getMostSpecificMethod(key.method(), key.targetClass());
        RequiresPermission classAnnotation =
                AnnotatedElementUtils.findMergedAnnotation(key.targetClass(), RequiresPermission.class);
        RequiresPermission methodAnnotation =
                AnnotatedElementUtils.findMergedAnnotation(specificMethod, RequiresPermission.class);
        if (methodAnnotation == null && specificMethod != key.method()) {
            methodAnnotation = AnnotatedElementUtils.findMergedAnnotation(key.method(), RequiresPermission.class);
        }
        if (classAnnotation == null && methodAnnotation == null) {
            return PermissionSpec.UNMATCHED;
        }
        return new PermissionSpec(true, toRequirement(classAnnotation), toRequirement(methodAnnotation));
    }

    private static Requirement toRequirement(RequiresPermission annotation) {
        if (annotation == null) {
            return null;
        }
        return new Requirement(annotation.value().clone(), annotation.mode());
    }

    private static boolean satisfies(SeedAdminPrincipal adminPrincipal, Requirement requirement) {
        String[] requiredCodes = requirement.codes();
        if (requiredCodes.length == 0) {
            return false;
        }
        if (requirement.mode() == MatchMode.ANY) {
            for (String code : requiredCodes) {
                if (adminPrincipal.hasPermission(code)) {
                    return true;
                }
            }
            return false;
        }
        for (String code : requiredCodes) {
            if (!adminPrincipal.hasPermission(code)) {
                return false;
            }
        }
        return true;
    }

    private record MethodClassKey(
            Method method,            // 切点方法
            Class<?> targetClass      // 剥离代理后缀后的目标实现类
    ) {
    }

    private record Requirement(
            String[] codes,           // 所需权限码列表
            MatchMode mode            // ALL / ANY 匹配模式
    ) {
    }

    private record PermissionSpec(
            boolean matched,                  // 是否需要权限拦截
            Requirement classRequirement,     // 类级别权限要求（可为 null）
            Requirement methodRequirement     // 方法级别权限要求（可为 null）
    ) {
        static final PermissionSpec UNMATCHED = new PermissionSpec(false, null, null);
    }
}
