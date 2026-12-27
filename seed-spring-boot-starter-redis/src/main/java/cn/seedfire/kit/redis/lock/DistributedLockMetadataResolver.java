package cn.seedfire.kit.redis.lock;

import java.lang.reflect.Method;
import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

import org.springframework.aop.support.AopUtils;
import org.springframework.boot.convert.DurationStyle;
import org.springframework.core.DefaultParameterNameDiscoverer;
import org.springframework.core.ParameterNameDiscoverer;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.expression.Expression;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.util.ClassUtils;

/**
 * {@link Locked} 注解元数据解析器与缓存（按 {@code (Method, targetClass)} 复合键缓存）。
 */
final class DistributedLockMetadataResolver {

    private static final ExpressionParser SPEL_PARSER = new SpelExpressionParser();
    private static final ParameterNameDiscoverer PARAMETER_NAME_DISCOVERER = new DefaultParameterNameDiscoverer();
    private static final Pattern STATIC_KEY_PATTERN = Pattern.compile("^[A-Za-z0-9_.:/\\-]+$");

    private final ConcurrentHashMap<MethodClassKey, LockMetadata> cache = new ConcurrentHashMap<>();

    /** 解析并缓存目标方法的 {@link Locked} 元数据（实现类声明优先于接口声明）。 */
    LockMetadata resolve(Method method, Class<?> targetClass) {
        if (method.getDeclaringClass() == Object.class || method.isSynthetic() || method.isBridge()) {
            return LockMetadata.UNMATCHED;
        }
        Class<?> effectiveClass = targetClass != null ? targetClass : method.getDeclaringClass();
        MethodClassKey cacheKey = new MethodClassKey(method, effectiveClass);
        return this.cache.computeIfAbsent(cacheKey, key -> doResolve(key.method(), key.targetClass()));
    }

    private LockMetadata doResolve(Method method, Class<?> targetClass) {
        Method specificMethod = AopUtils.getMostSpecificMethod(method, targetClass);
        Locked annotation = AnnotatedElementUtils.findMergedAnnotation(specificMethod, Locked.class);
        if (annotation == null && specificMethod != method) {
            annotation = AnnotatedElementUtils.findMergedAnnotation(method, Locked.class);
        }
        if (annotation == null) {
            return LockMetadata.UNMATCHED;
        }

        Class<?> userClass = ClassUtils.getUserClass(targetClass);
        String methodDisplay = userClass.getSimpleName() + "#" + specificMethod.getName();

        Duration leaseTime = parseDuration(annotation.leaseTime(), "leaseTime", methodDisplay);
        Duration waitTime = parseDuration(annotation.waitTime(), "waitTime", methodDisplay);
        validateDurations(leaseTime, waitTime, methodDisplay);
        validateReturnType(specificMethod, annotation.onFail(), methodDisplay);

        KeySpec keySpec = compileKeySpec(annotation.key(), userClass, specificMethod, methodDisplay);
        String[] parameterNames = keySpec.mode() == KeyMode.SPEL
                ? resolveParameterNames(specificMethod, method)
                : null;
        String customMessage = annotation.message() == null ? "" : annotation.message().strip();

        return new LockMetadata(
                true,
                specificMethod,
                methodDisplay,
                keySpec.mode(),
                keySpec.staticKey(),
                keySpec.expression(),
                parameterNames,
                leaseTime,
                waitTime,
                annotation.onFail(),
                customMessage);
    }

    private static String[] resolveParameterNames(Method specificMethod, Method declaredMethod) {
        String[] names = PARAMETER_NAME_DISCOVERER.getParameterNames(specificMethod);
        if (names == null && specificMethod != declaredMethod) {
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

    private static KeySpec compileKeySpec(String rawKey, Class<?> userClass, Method specificMethod, String methodDisplay) {
        if (rawKey == null || rawKey.isBlank()) {
            return new KeySpec(KeyMode.DEFAULT_METHOD, userClass.getSimpleName() + ":" + specificMethod.getName(), null);
        }
        String trimmed = rawKey.strip();
        if (STATIC_KEY_PATTERN.matcher(trimmed).matches()) {
            return new KeySpec(KeyMode.STATIC, trimmed, null);
        }
        try {
            return new KeySpec(KeyMode.SPEL, null, SPEL_PARSER.parseExpression(trimmed));
        } catch (RuntimeException ex) {
            throw new IllegalArgumentException(
                    "Invalid SpEL expression in @Locked.key '" + rawKey + "' on " + methodDisplay, ex);
        }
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
            Class<?> targetClass                // 目标类
    ) {
    }
}
