package cn.seedfire.kit.redis.lock;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

import org.springframework.aop.support.AopUtils;
import org.springframework.boot.convert.DurationStyle;
import org.springframework.core.DefaultParameterNameDiscoverer;
import org.springframework.core.ParameterNameDiscoverer;
import org.springframework.core.annotation.MergedAnnotation;
import org.springframework.core.annotation.MergedAnnotations;
import org.springframework.core.annotation.MergedAnnotations.SearchStrategy;
import org.springframework.expression.Expression;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.SpelNode;
import org.springframework.expression.spel.ast.VariableReference;
import org.springframework.expression.spel.standard.SpelExpression;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.util.ClassUtils;

/**
 * {@link Locked} 注解元数据解析器与缓存（按 {@code (Method, userClass)} 复合键缓存）。
 *
 * <p>在解析阶段集中完成代理可行性校验（拦截 {@code private}/{@code static} 及无接口契约的 {@code final} 类/方法）、
 * 时长范围与基本类型 {@code SKIP} 校验、疑似漏写 {@code '#'} 静态键检测以及 SpEL 参数变量名静态校验，
 * 确保配置错误在应用启动期直接 fail-fast。
 */
final class DistributedLockMetadataResolver {

    private static final ExpressionParser SPEL_PARSER = new SpelExpressionParser();
    private static final ParameterNameDiscoverer PARAMETER_NAME_DISCOVERER = new DefaultParameterNameDiscoverer();
    private static final Pattern STATIC_KEY_PATTERN = Pattern.compile("^[A-Za-z0-9_.:/\\-]+$");

    private final ConcurrentHashMap<MethodClassKey, LockMetadata> cache = new ConcurrentHashMap<>();

    /** 解析并缓存目标方法的 {@link Locked} 元数据（实现类声明优先于接口声明）。 */
    LockMetadata resolve(Method method, Class<?> targetClass) {
        if (isFrameworkIgnoredMethod(method)) {
            return LockMetadata.UNMATCHED;
        }
        Class<?> userClass = targetClass != null
                ? ClassUtils.getUserClass(targetClass)
                : method.getDeclaringClass();
        var cacheKey = new MethodClassKey(method, userClass);
        return this.cache.computeIfAbsent(cacheKey, key -> doResolve(key.method(), key.targetClass()));
    }

    private LockMetadata doResolve(Method method, Class<?> userClass) {
        Method specificMethod = AopUtils.getMostSpecificMethod(method, userClass);
        if (isFrameworkIgnoredMethod(specificMethod)) {
            return LockMetadata.UNMATCHED;
        }

        MergedAnnotation<Locked> merged = MergedAnnotations
                .from(specificMethod, SearchStrategy.TYPE_HIERARCHY)
                .get(Locked.class);
        if (!merged.isPresent() && specificMethod != method) {
            merged = MergedAnnotations
                    .from(method, SearchStrategy.TYPE_HIERARCHY)
                    .get(Locked.class);
        }
        if (!merged.isPresent()) {
            return LockMetadata.UNMATCHED;
        }

        String methodDisplay = userClass.getSimpleName() + "#" + specificMethod.getName();
        validateProxyableMethod(specificMethod, userClass, methodDisplay);

        Locked annotation = merged.synthesize();
        Method sourceMethod = (merged.getSource() instanceof Method m) ? m : specificMethod;

        Duration leaseTime = parseDuration(annotation.leaseTime(), "leaseTime", methodDisplay);
        Duration waitTime = parseDuration(annotation.waitTime(), "waitTime", methodDisplay);
        validateDurations(leaseTime, waitTime, methodDisplay);
        validateReturnType(specificMethod, annotation.onFail(), methodDisplay);

        int parameterCount = specificMethod.getParameterCount();
        String[] parameterNames = parameterCount > 0
                ? resolveParameterNames(sourceMethod, specificMethod, method)
                : null;
        KeySpec keySpec = compileKeySpec(
                annotation.key(), userClass, specificMethod, parameterCount, parameterNames, methodDisplay);
        String[] effectiveParamNames = keySpec.mode() == KeyMode.SPEL ? parameterNames : null;
        String customMessage = annotation.message() == null ? "" : annotation.message().strip();

        return new LockMetadata(
                true,
                specificMethod,
                methodDisplay,
                keySpec.mode(),
                keySpec.staticKey(),
                keySpec.expression(),
                effectiveParamNames,
                leaseTime,
                waitTime,
                annotation.onFail(),
                customMessage);
    }

    private static boolean isFrameworkIgnoredMethod(Method method) {
        return method.getDeclaringClass() == Object.class || method.isSynthetic() || method.isBridge();
    }

    private static void validateProxyableMethod(Method specificMethod, Class<?> userClass, String methodDisplay) {
        int modifiers = specificMethod.getModifiers();
        if (Modifier.isStatic(modifiers)) {
            throw new IllegalStateException(
                    "@Locked cannot be applied to static method on " + methodDisplay);
        }
        if (Modifier.isPrivate(modifiers)) {
            throw new IllegalStateException(
                    "@Locked cannot be applied to private method on " + methodDisplay);
        }
        if ((Modifier.isFinal(modifiers) || Modifier.isFinal(userClass.getModifiers()))
                && !isDeclaredOnImplementedInterface(specificMethod, userClass)) {
            throw new IllegalStateException(
                    "@Locked cannot be applied to unproxyable final class or method without an interface contract on "
                            + methodDisplay);
        }
    }

    private static boolean isDeclaredOnImplementedInterface(Method specificMethod, Class<?> userClass) {
        if (!Modifier.isPublic(specificMethod.getModifiers())) {
            return false;
        }
        String name = specificMethod.getName();
        Class<?>[] paramTypes = specificMethod.getParameterTypes();
        for (Class<?> iface : ClassUtils.getAllInterfacesForClassAsSet(userClass)) {
            if (ClassUtils.hasMethod(iface, name, paramTypes)) {
                return true;
            }
        }
        return false;
    }

    private static String[] resolveParameterNames(Method sourceMethod, Method specificMethod, Method declaredMethod) {
        String[] names = PARAMETER_NAME_DISCOVERER.getParameterNames(sourceMethod);
        if (names == null && sourceMethod != specificMethod) {
            names = PARAMETER_NAME_DISCOVERER.getParameterNames(specificMethod);
        }
        if (names == null && declaredMethod != specificMethod && declaredMethod != sourceMethod) {
            names = PARAMETER_NAME_DISCOVERER.getParameterNames(declaredMethod);
        }
        return names;
    }

    private static Duration parseDuration(String raw, String attributeName, String methodDisplay) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException(
                    "@Locked." + attributeName + " must not be blank on " + methodDisplay);
        }
        try {
            return DurationStyle.detectAndParse(raw.strip());
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException(
                    "Invalid @Locked." + attributeName + " '" + raw + "' on " + methodDisplay, ex);
        }
    }

    private static void validateDurations(Duration leaseTime, Duration waitTime, String methodDisplay) {
        try {
            DistributedLock.validateLeaseTime(leaseTime);
            DistributedLock.validateWaitTime(waitTime);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException(
                    "Invalid @Locked duration on " + methodDisplay + ": " + ex.getMessage(), ex);
        }
    }

    private static void validateReturnType(Method method, Locked.FailStrategy onFail, String methodDisplay) {
        if (onFail == Locked.FailStrategy.SKIP) {
            Class<?> returnType = method.getReturnType();
            if (returnType.isPrimitive() && returnType != void.class) {
                throw new IllegalStateException(
                        "@Locked(onFail = FailStrategy.SKIP) cannot be applied to primitive return type '"
                                + returnType.getName() + "' on " + methodDisplay);
            }
        }
    }

    private static KeySpec compileKeySpec(
            String rawKey,
            Class<?> userClass,
            Method specificMethod,
            int parameterCount,
            String[] parameterNames,
            String methodDisplay) {
        if (rawKey == null || rawKey.isBlank()) {
            return new KeySpec(KeyMode.DEFAULT_METHOD, userClass.getSimpleName() + ":" + specificMethod.getName(), null);
        }
        String trimmed = rawKey.strip();
        if (STATIC_KEY_PATTERN.matcher(trimmed).matches()) {
            guardSuspectedMissingHashPrefix(trimmed, parameterCount, parameterNames, methodDisplay);
            return new KeySpec(KeyMode.STATIC, trimmed, null);
        }
        Expression expression;
        try {
            expression = SPEL_PARSER.parseExpression(trimmed);
        } catch (RuntimeException ex) {
            throw new IllegalArgumentException(
                    "Invalid SpEL expression in @Locked.key '" + rawKey + "' on " + methodDisplay, ex);
        }
        if (expression instanceof SpelExpression spelExpression) {
            validateSpelVariables(spelExpression.getAST(), parameterCount, parameterNames, methodDisplay);
        }
        return new KeySpec(KeyMode.SPEL, null, expression);
    }

    private static void guardSuspectedMissingHashPrefix(
            String staticKey,
            int parameterCount,
            String[] parameterNames,
            String methodDisplay) {
        if (parameterCount <= 0 || staticKey.indexOf(':') >= 0) {
            return;
        }
        int dotIndex = staticKey.indexOf('.');
        String head = dotIndex >= 0 ? staticKey.substring(0, dotIndex) : staticKey;
        if (isDeclaredParameterName(head, parameterNames) || isValidPositionalVariable(head, parameterCount)) {
            throw new IllegalArgumentException(
                    "Suspected missing '#' in @Locked.key '" + staticKey + "' matching parameter '" + head
                            + "' on " + methodDisplay + " (use '#" + staticKey
                            + "' for dynamic SpEL or add a namespace prefix with ':' for a static key)");
        }
    }

    private static void validateSpelVariables(
            SpelNode node,
            int parameterCount,
            String[] parameterNames,
            String methodDisplay) {
        if (node == null) {
            return;
        }
        if (node instanceof VariableReference varRef) {
            String ast = varRef.toStringAST();
            String varName = ast.startsWith("#") ? ast.substring(1) : ast;
            if (!"this".equals(varName) && !"root".equals(varName)
                    && !isDeclaredParameterName(varName, parameterNames)
                    && !isValidPositionalVariable(varName, parameterCount)) {
                if (parameterCount > 0 && parameterNames == null) {
                    throw new IllegalArgumentException(
                            "Cannot resolve parameter variable '#" + varName + "' in @Locked.key on "
                                    + methodDisplay + " because parameter names are unavailable "
                                    + "(compile with '-parameters' or use positional '#p0')");
                }
                throw new IllegalArgumentException(
                        "Unknown parameter variable '#" + varName + "' in @Locked.key on " + methodDisplay);
            }
        }
        for (int i = 0; i < node.getChildCount(); i++) {
            validateSpelVariables(node.getChild(i), parameterCount, parameterNames, methodDisplay);
        }
    }

    private static boolean isDeclaredParameterName(String candidate, String[] parameterNames) {
        if (parameterNames == null) {
            return false;
        }
        for (String paramName : parameterNames) {
            if (candidate.equals(paramName)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isValidPositionalVariable(String candidate, int parameterCount) {
        if (parameterCount <= 0 || candidate.length() < 2) {
            return false;
        }
        char prefix = candidate.charAt(0);
        if (prefix != 'p' && prefix != 'a') {
            return false;
        }
        if (candidate.length() > 1 && candidate.charAt(1) == '0' && candidate.length() > 2) {
            return false;
        }
        int index = 0;
        for (int i = 1; i < candidate.length(); i++) {
            char c = candidate.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
            index = index * 10 + (c - '0');
            if (index >= parameterCount) {
                return false;
            }
        }
        return true;
    }

    enum KeyMode {
        DEFAULT_METHOD,    // 默认 <SimpleClassName>:<methodName>
        STATIC,            // 纯静态业务键（严格匹配 [A-Za-z0-9_.:/-]+）
        SPEL               // SpEL 动态表达式
    }

    record LockMetadata(
            boolean matched,                    // 是否命中 @Locked
            Method specificMethod,              // 实现类具体方法
            String methodDisplay,               // Class#method 可读展示名
            KeyMode keyMode,                    // 键解析模式
            String staticKey,                   // 默认键或静态键
            Expression expression,              // 预编译 SpEL 表达式（仅 SPEL 模式非空）
            String[] parameterNames,            // 预解析参数名数组（仅 SPEL 模式按需缓存）
            Duration leaseTime,                 // 租约有效期
            Duration waitTime,                  // 最大等待时长
            Locked.FailStrategy onFail,         // 获取锁失败策略
            String customMessage                // 自定义失败提示文案
    ) {
        static final LockMetadata UNMATCHED = new LockMetadata(
                false, null, null, null, null, null, null, null, null, null, null);
    }

    private record KeySpec(
            KeyMode mode,                       // 键解析模式
            String staticKey,                   // 静态键值
            Expression expression               // 预编译 SpEL 表达式
    ) {
    }

    private record MethodClassKey(
            Method method,                      // 切点传入方法
            Class<?> targetClass                // 剥离代理后缀后的目标实现类
    ) {
    }
}
