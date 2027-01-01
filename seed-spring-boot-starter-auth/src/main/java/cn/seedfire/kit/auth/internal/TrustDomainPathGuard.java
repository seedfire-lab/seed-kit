package cn.seedfire.kit.auth.internal;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.ApplicationContext;
import org.springframework.core.MethodParameter;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.util.ClassUtils;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import cn.seedfire.kit.auth.AbstractInnerApiSignatureFilter;
import cn.seedfire.kit.auth.CurrentAdmin;
import cn.seedfire.kit.auth.CurrentUser;
import cn.seedfire.kit.auth.PermitAuthenticatedAdmin;
import cn.seedfire.kit.auth.RequiresPermission;
import cn.seedfire.kit.auth.SeedAuthProperties;
import cn.seedfire.kit.auth.SeedAuthProperties.PathGuard.InnerSignatureCheck;
import cn.seedfire.kit.web.signature.AbstractOpenApiSignatureFilter;

/**
 * 启动期信任域路径与权限声明硬护栏（{@link SmartInitializingSingleton}）。
 *
 * <p>扫描全部 {@link RequestMappingHandlerMapping} 业务端点并一次性汇总全部违规后阻断启动：
 * <ol>
 *   <li>路径前缀白名单：除豁免模式外全部落入 {@code /public}、{@code /c}、{@code /admin}、{@code /open}、{@code /hook}、{@code /inner}；</li>
 *   <li>{@code /admin/**} 写接口（{@code POST}/{@code PUT}/{@code PATCH}/{@code DELETE} 或未限定方法）必须声明
 *       {@link RequiresPermission}（类或方法级）或 {@link PermitAuthenticatedAdmin}；</li>
 *   <li>{@link RequiresPermission} 权限码不可为空且须匹配 {@code ^<app-code>:[a-z0-9_-]+:[a-z0-9_-]+$}；</li>
 *   <li>跨信任域参数注解防误用：禁止 {@link CurrentAdmin} 用于 {@code /c/**}/{@code /public/**}，禁止 {@link CurrentUser} 用于 {@code /admin/**}。</li>
 * </ol>
 *
 * @since 0.5.3
 */
public final class TrustDomainPathGuard implements SmartInitializingSingleton {

    private static final Logger log = LoggerFactory.getLogger(TrustDomainPathGuard.class);
    private static final Set<RequestMethod> WRITE_METHODS = EnumSet.of(
            RequestMethod.POST, RequestMethod.PUT, RequestMethod.PATCH, RequestMethod.DELETE);

    private final ApplicationContext applicationContext;    // Spring 容器上下文
    private final SeedAuthProperties properties;            // 认证与路径护栏配置
    private final Pattern permissionCodePattern;            // 绑定当前 appCode 的三段式权限码正则

    public TrustDomainPathGuard(ApplicationContext applicationContext, SeedAuthProperties properties) {
        this.applicationContext = applicationContext;
        this.properties = properties;
        this.permissionCodePattern = Pattern.compile(
                "^" + Pattern.quote(properties.getAppCode()) + ":[a-z0-9_-]+:[a-z0-9_-]+$");
    }

    @Override
    public void afterSingletonsInstantiated() {
        if (!this.properties.getPathGuard().isEnabled()) {
            return;
        }

        Map<String, RequestMappingHandlerMapping> mappings =
                this.applicationContext.getBeansOfType(RequestMappingHandlerMapping.class, false, false);
        List<String> violations = new ArrayList<>();
        Set<Class<?>> checkedClasses = new HashSet<>();
        Set<Method> checkedMethods = new HashSet<>();
        boolean hasInnerEndpoints = false;

        for (RequestMappingHandlerMapping mapping : mappings.values()) {
            for (Map.Entry<RequestMappingInfo, HandlerMethod> entry : mapping.getHandlerMethods().entrySet()) {
                if (validateHandlerMapping(entry.getKey(), entry.getValue(), violations, checkedClasses, checkedMethods)) {
                    hasInnerEndpoints = true;
                }
            }
        }

        if (hasInnerEndpoints && !hasRegisteredInnerSignatureFilter()) {
            var checkMode = this.properties.getPathGuard().getInnerSignatureCheck();
            if (checkMode == InnerSignatureCheck.FAIL) {
                violations.add("Detected /inner/** endpoints but no AbstractInnerApiSignatureFilter "
                        + "(or FilterRegistrationBean covering /inner/*) was registered");
            } else if (checkMode == InnerSignatureCheck.WARN) {
                log.warn("[SEED_AUTH_PATH_GUARD] Detected /inner/** endpoints but no AbstractInnerApiSignatureFilter "
                        + "(or FilterRegistrationBean covering /inner/*) was registered; ensure /inner/** is protected");
            }
        }

        if (!violations.isEmpty()) {
            var messageBuilder = new StringBuilder("SeedKit TrustDomainPathGuard detected ")
                    .append(violations.size())
                    .append(" violation(s):");
            for (String violation : violations) {
                messageBuilder.append("\n  - ").append(violation);
            }
            throw new IllegalStateException(messageBuilder.toString());
        }
    }

    // ---------- 四项硬校验步骤 ----------

    private boolean validateHandlerMapping(RequestMappingInfo mappingInfo,
                                           HandlerMethod handlerMethod,
                                           List<String> violations,
                                           Set<Class<?>> checkedClasses,
                                           Set<Method> checkedMethods) {
        Class<?> beanType = ClassUtils.getUserClass(handlerMethod.getBeanType());
        Method method = handlerMethod.getMethod();
        var endpointName = beanType.getSimpleName() + "#" + method.getName();

        // 校验类与方法上的 @RequiresPermission 权限码格式与 AOP 可代理性（无论路径是否豁免，声明了即校验）
        RequiresPermission classPermission = AnnotatedElementUtils.findMergedAnnotation(beanType, RequiresPermission.class);
        if (classPermission != null && checkedClasses.add(beanType)) {
            validatePermissionAnnotation(classPermission, beanType.getSimpleName(), violations);
        }
        RequiresPermission methodPermission = AnnotatedElementUtils.findMergedAnnotation(method, RequiresPermission.class);
        if (methodPermission != null && checkedMethods.add(method)) {
            validatePermissionAnnotation(methodPermission, endpointName, violations);
        }
        if (classPermission != null || methodPermission != null) {
            validatePermissionProxyability(beanType, method, endpointName, violations);
        }

        boolean hasPermitAuthenticatedAdmin = AnnotatedElementUtils.hasAnnotation(method, PermitAuthenticatedAdmin.class);
        boolean hasPermissionOrPermit = classPermission != null || methodPermission != null || hasPermitAuthenticatedAdmin;
        boolean isWriteEndpoint = isWriteEndpoint(mappingInfo.getMethodsCondition().getMethods());
        boolean matchedInner = false;

        Set<String> patterns = mappingInfo.getPatternValues();
        for (String pattern : patterns) {
            var normalizedPattern = normalizePattern(pattern);
            if (PathNormalizer.matchesAnyPattern(normalizedPattern, this.properties.getPathGuard().getExcludePatterns())) {
                continue;
            }

            // 规则 1：路径前缀白名单
            if (!PathNormalizer.matchesAnyAllowedDomainPrefix(normalizedPattern)) {
                violations.add("Endpoint " + endpointName + " path '" + normalizedPattern
                        + "' is outside allowed trust-domain prefixes (/public, /c, /admin, /open, /hook, /inner)");
                continue;
            }

            boolean isAdminDomain = PathNormalizer.matchesPrefix(normalizedPattern, "/admin");
            if (PathNormalizer.matchesPrefix(normalizedPattern, "/inner")) {
                matchedInner = true;
            }

            // 规则 2：/admin/** 写接口必须声明 @RequiresPermission 或 @PermitAuthenticatedAdmin
            if (isAdminDomain && isWriteEndpoint && !hasPermissionOrPermit) {
                violations.add("Admin write endpoint " + endpointName + " (" + normalizedPattern
                        + ") must declare @RequiresPermission or @PermitAuthenticatedAdmin");
            }

            // 规则 3b：禁止在非 /admin/** 域误标 @RequiresPermission 或 @PermitAuthenticatedAdmin
            if (!isAdminDomain && hasPermissionOrPermit) {
                violations.add("Cross-domain misuse on " + endpointName + " (" + normalizedPattern
                        + "): @RequiresPermission and @PermitAuthenticatedAdmin are only allowed on /admin/** endpoints");
            }

            // 规则 4：禁止跨信任域参数注解误用
            validateParameterAnnotations(handlerMethod, normalizedPattern, endpointName, violations);
        }
        return matchedInner;
    }

    private boolean hasRegisteredInnerSignatureFilter() {
        if (!this.applicationContext.getBeansOfType(AbstractInnerApiSignatureFilter.class, false, false).isEmpty()) {
            return true;
        }
        Map<String, FilterRegistrationBean> registrations =
                this.applicationContext.getBeansOfType(FilterRegistrationBean.class, false, false);
        for (FilterRegistrationBean<?> registration : registrations.values()) {
            var filter = registration.getFilter();
            if (filter instanceof AbstractInnerApiSignatureFilter) {
                return true;
            }
            if (filter instanceof AbstractOpenApiSignatureFilter<?>
                    && coversInnerUrlPattern(registration.getUrlPatterns())) {
                return true;
            }
        }
        return false;
    }

    private static boolean coversInnerUrlPattern(Collection<String> urlPatterns) {
        if (urlPatterns == null || urlPatterns.isEmpty()) {
            return false;
        }
        for (String rawPattern : urlPatterns) {
            if (rawPattern == null || rawPattern.isBlank()) {
                continue;
            }
            var pattern = rawPattern.strip();
            if ("/inner".equals(pattern) || pattern.startsWith("/inner/")) {
                return true;
            }
        }
        return false;
    }

    private void validatePermissionAnnotation(RequiresPermission annotation,
                                              String targetDisplay,
                                              List<String> violations) {
        String[] codes = annotation.value();
        if (codes == null || codes.length == 0) {
            violations.add("@RequiresPermission on " + targetDisplay + " must not have an empty value array");
            return;
        }
        for (String code : codes) {
            if (code == null || !this.permissionCodePattern.matcher(code.strip()).matches()) {
                violations.add("Invalid @RequiresPermission code '" + code + "' on " + targetDisplay
                        + ": must match '<" + this.properties.getAppCode() + ">:<resource>:<action>'");
            }
        }
    }

    private static void validatePermissionProxyability(Class<?> beanType,
                                                       Method method,
                                                       String endpointName,
                                                       List<String> violations) {
        int methodModifiers = method.getModifiers();
        if (Modifier.isPrivate(methodModifiers)
                || Modifier.isFinal(methodModifiers)
                || Modifier.isStatic(methodModifiers)) {
            violations.add("@RequiresPermission on " + endpointName
                    + " cannot be intercepted by Spring AOP because the method is private, final, or static");
        }
        if (Modifier.isFinal(beanType.getModifiers()) && !isDeclaredOnInterface(beanType, method)) {
            violations.add("@RequiresPermission on " + endpointName
                    + " cannot be intercepted by Spring CGLIB proxy because class "
                    + beanType.getSimpleName() + " is final");
        }
    }

    private static boolean isDeclaredOnInterface(Class<?> beanType, Method method) {
        for (Class<?> iface : ClassUtils.getAllInterfacesForClassAsSet(beanType)) {
            try {
                iface.getMethod(method.getName(), method.getParameterTypes());
                return true;
            } catch (NoSuchMethodException ignored) {
                // continue scanning interfaces
            }
        }
        return false;
    }

    private static void validateParameterAnnotations(HandlerMethod handlerMethod,
                                                     String normalizedPattern,
                                                     String endpointName,
                                                     List<String> violations) {
        boolean isUserOrPublicDomain = PathNormalizer.matchesPrefix(normalizedPattern, "/c")
                || PathNormalizer.matchesPrefix(normalizedPattern, "/public");
        boolean isAdminDomain = PathNormalizer.matchesPrefix(normalizedPattern, "/admin");

        for (MethodParameter parameter : handlerMethod.getMethodParameters()) {
            boolean hasCurrentUser = parameter.hasParameterAnnotation(CurrentUser.class);
            boolean hasCurrentAdmin = parameter.hasParameterAnnotation(CurrentAdmin.class);

            if (hasCurrentUser && hasCurrentAdmin) {
                violations.add("Invalid parameter annotation on " + endpointName + " (" + normalizedPattern
                        + "): parameter cannot declare both @CurrentUser and @CurrentAdmin");
            }
            if (hasCurrentUser && !SeedPrincipalArgumentResolver.isSupportedUserParameterType(parameter)) {
                violations.add("Unsupported @CurrentUser parameter type on " + endpointName + " (" + normalizedPattern
                        + "): expected SeedUserPrincipal or Optional<SeedUserPrincipal>, actual "
                        + parameter.getGenericParameterType().getTypeName());
            }
            if (hasCurrentAdmin && !SeedPrincipalArgumentResolver.isSupportedAdminParameterType(parameter)) {
                violations.add("Unsupported @CurrentAdmin parameter type on " + endpointName + " (" + normalizedPattern
                        + "): expected SeedAdminPrincipal, actual "
                        + parameter.getGenericParameterType().getTypeName());
            }

            if (hasCurrentAdmin && !isAdminDomain) {
                violations.add("Cross-domain misuse on " + endpointName + " (" + normalizedPattern
                        + "): @CurrentAdmin is only allowed on /admin/** endpoints");
            }
            if (hasCurrentUser && !isUserOrPublicDomain) {
                violations.add("Cross-domain misuse on " + endpointName + " (" + normalizedPattern
                        + "): @CurrentUser is only allowed on /c/** and /public/** endpoints");
            }
        }
    }

    private static boolean isWriteEndpoint(Set<RequestMethod> declaredMethods) {
        if (declaredMethods == null || declaredMethods.isEmpty()) {
            // 未显式限定 HTTP 方法的 @RequestMapping 允许 POST/PUT/PATCH/DELETE，按写接口从严要求
            return true;
        }
        for (RequestMethod method : declaredMethods) {
            if (WRITE_METHODS.contains(method)) {
                return true;
            }
        }
        return false;
    }

    private static String normalizePattern(String rawPattern) {
        if (rawPattern == null || rawPattern.isBlank()) {
            return "/";
        }
        var trimmed = rawPattern.strip();
        if (!trimmed.startsWith("/")) {
            trimmed = "/" + trimmed;
        }
        while (trimmed.length() > 1 && trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }
}
