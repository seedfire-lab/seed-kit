package cn.seedfire.kit.logging.methodlog;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Parameter;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.aop.support.AopUtils;
import org.springframework.core.DefaultParameterNameDiscoverer;
import org.springframework.core.ParameterNameDiscoverer;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.core.annotation.MergedAnnotation;
import org.springframework.core.annotation.MergedAnnotations;
import org.springframework.core.annotation.MergedAnnotations.SearchStrategy;
import org.springframework.util.ClassUtils;

import cn.seedfire.kit.logging.methodlog.LogMethod.TriState;
import cn.seedfire.kit.logging.methodlog.SeedMethodLogProperties.MethodLogLevel;

/**
 * 切点与拦截器共享的方法日志元数据解析器。
 *
 * <p>按 {@code (Method, userClass)} 复合键缓存解析结果，彻底规避多实现类共享同一接口 {@link Method} 导致的缓存串扰，
 * 并统一保证：
 * <ul>
 *   <li>{@link LogIgnore} 在类型层级、实现方法、接口方法及参数位置上采用并集语义（任一侧声明即生效）；</li>
 *   <li>{@link LogMethod} 按「实现类方法 &gt; 接口方法 &gt; 类型层级 &gt; Controller 默认」逐级回退解析；</li>
 *   <li>参数名与参数级忽略掩码在首次解析时预计算，消除热路径重复反射。</li>
 * </ul>
 */
final class MethodLogMetadataResolver {

    private static final String CONTROLLER_ANNOTATION_NAME = "org.springframework.stereotype.Controller";

    private static final ParameterNameDiscoverer PARAMETER_NAME_DISCOVERER = new DefaultParameterNameDiscoverer();

    private final SeedMethodLogProperties properties;                                      // 切面配置快照
    private final ConcurrentHashMap<MethodClassKey, ResolvedMetadata> cache = new ConcurrentHashMap<>();

    MethodLogMetadataResolver(SeedMethodLogProperties properties) {
        this.properties = Objects.requireNonNull(properties, "properties must not be null");
    }

    /** 解析并缓存目标方法的日志切面元数据（不匹配时返回 {@link ResolvedMetadata#SKIP}）。 */
    ResolvedMetadata resolve(Method method, Class<?> targetClass) {
        Class<?> userClass = targetClass != null
                ? ClassUtils.getUserClass(targetClass)
                : method.getDeclaringClass();
        var cacheKey = new MethodClassKey(method, userClass);
        return cache.computeIfAbsent(cacheKey, key -> computeMetadata(key.method(), key.targetClass()));
    }

    private ResolvedMetadata computeMetadata(Method invokedMethod, Class<?> userClass) {
        if (isExcludedJdkOrSyntheticMethod(invokedMethod)) {
            return ResolvedMetadata.SKIP;
        }
        Method specificMethod = AopUtils.getMostSpecificMethod(invokedMethod, userClass);
        if (isExcludedJdkOrSyntheticMethod(specificMethod)) {
            return ResolvedMetadata.SKIP;
        }

        // 1. @LogIgnore 并集语义：类层级、实现方法或接口方法任一侧标注即跳过
        if (isIgnored(invokedMethod, specificMethod, userClass)) {
            return ResolvedMetadata.SKIP;
        }

        // 2. 按优先级解析 @LogMethod（实现方法 > 接口方法 > 类/接口层级）
        boolean isPublic = Modifier.isPublic(specificMethod.getModifiers());
        LogMethod specificAnnotation = findDirectLogMethod(specificMethod);
        LogMethod invokedAnnotation = specificMethod.equals(invokedMethod) ? null : findDirectLogMethod(invokedMethod);
        LogMethod typeAnnotation = isPublic ? findTypeLogMethod(userClass) : null;

        boolean hasExplicitLogMethod = specificAnnotation != null
                || invokedAnnotation != null
                || typeAnnotation != null;
        boolean matchedController = !hasExplicitLogMethod
                && isPublic
                && properties.isControllerEnabled()
                && isControllerType(userClass);
        if (!hasExplicitLogMethod && !matchedController) {
            return ResolvedMetadata.SKIP;
        }

        // 3. 合并最终生效级别、入参/出参开关与参数预计算元数据
        MethodLogLevel defaultLevel = matchedController ? properties.getControllerLevel() : properties.getMethodLevel();
        MethodLogLevel effectiveLevel = resolveLevel(specificAnnotation, invokedAnnotation, typeAnnotation, defaultLevel);
        boolean effectiveLogArgs = resolveToggle(
                specificAnnotation != null ? specificAnnotation.logArgs() : TriState.INHERIT,
                invokedAnnotation != null ? invokedAnnotation.logArgs() : TriState.INHERIT,
                typeAnnotation != null ? typeAnnotation.logArgs() : TriState.INHERIT,
                properties.isLogArgs());
        boolean effectiveLogResult = resolveToggle(
                specificAnnotation != null ? specificAnnotation.logResult() : TriState.INHERIT,
                invokedAnnotation != null ? invokedAnnotation.logResult() : TriState.INHERIT,
                typeAnnotation != null ? typeAnnotation.logResult() : TriState.INHERIT,
                properties.isLogResult());

        String[] parameterNames = resolveParameterNames(invokedMethod, specificMethod);
        boolean[] ignoredParams = resolveIgnoredParameters(invokedMethod, specificMethod);
        boolean voidReturn = specificMethod.getReturnType() == void.class
                || specificMethod.getReturnType() == Void.class;
        String methodSignature = userClass.getSimpleName() + "#" + specificMethod.getName();
        Logger targetLogger = LoggerFactory.getLogger(userClass);

        return new ResolvedMetadata(
                true,
                targetLogger,
                methodSignature,
                effectiveLevel,
                effectiveLogArgs,
                effectiveLogResult,
                voidReturn,
                parameterNames,
                ignoredParams);
    }

    private static boolean isExcludedJdkOrSyntheticMethod(Method method) {
        return method.getDeclaringClass() == Object.class || method.isSynthetic() || method.isBridge();
    }

    private static boolean isIgnored(Method invokedMethod, Method specificMethod, Class<?> userClass) {
        if (MergedAnnotations.from(userClass, SearchStrategy.TYPE_HIERARCHY).isPresent(LogIgnore.class)) {
            return true;
        }
        if (AnnotatedElementUtils.hasAnnotation(specificMethod, LogIgnore.class)) {
            return true;
        }
        return !specificMethod.equals(invokedMethod)
                && AnnotatedElementUtils.hasAnnotation(invokedMethod, LogIgnore.class);
    }

    private static LogMethod findDirectLogMethod(Method method) {
        MergedAnnotation<LogMethod> direct = MergedAnnotations.from(method, SearchStrategy.DIRECT).get(LogMethod.class);
        return direct.isPresent() ? direct.synthesize() : null;
    }

    private static LogMethod findTypeLogMethod(Class<?> userClass) {
        MergedAnnotation<LogMethod> hierarchy = MergedAnnotations.from(userClass, SearchStrategy.TYPE_HIERARCHY)
                .get(LogMethod.class);
        return hierarchy.isPresent() ? hierarchy.synthesize() : null;
    }

    private static boolean isControllerType(Class<?> userClass) {
        return MergedAnnotations.from(userClass, SearchStrategy.TYPE_HIERARCHY).isPresent(CONTROLLER_ANNOTATION_NAME);
    }

    private static MethodLogLevel resolveLevel(
            LogMethod specific,
            LogMethod invoked,
            LogMethod typeLevel,
            MethodLogLevel defaultLevel) {
        MethodLogLevel fromSpecific = toMethodLogLevel(specific);
        if (fromSpecific != null) {
            return fromSpecific;
        }
        MethodLogLevel fromInvoked = toMethodLogLevel(invoked);
        if (fromInvoked != null) {
            return fromInvoked;
        }
        MethodLogLevel fromType = toMethodLogLevel(typeLevel);
        return fromType != null ? fromType : defaultLevel;
    }

    private static MethodLogLevel toMethodLogLevel(LogMethod annotation) {
        if (annotation == null) {
            return null;
        }
        return switch (annotation.level()) {
            case DEBUG -> MethodLogLevel.DEBUG;
            case INFO -> MethodLogLevel.INFO;
            case INHERIT -> null;
        };
    }

    private static boolean resolveToggle(TriState specific, TriState invoked, TriState typeLevel, boolean defaultValue) {
        if (specific != TriState.INHERIT) {
            return specific == TriState.TRUE;
        }
        if (invoked != TriState.INHERIT) {
            return invoked == TriState.TRUE;
        }
        if (typeLevel != TriState.INHERIT) {
            return typeLevel == TriState.TRUE;
        }
        return defaultValue;
    }

    private static String[] resolveParameterNames(Method invokedMethod, Method specificMethod) {
        int count = specificMethod.getParameterCount();
        if (count == 0) {
            return new String[0];
        }
        String[] discovered = PARAMETER_NAME_DISCOVERER.getParameterNames(specificMethod);
        if (discovered == null && !specificMethod.equals(invokedMethod)) {
            discovered = PARAMETER_NAME_DISCOVERER.getParameterNames(invokedMethod);
        }
        String[] names = new String[count];
        for (int i = 0; i < count; i++) {
            if (discovered != null && i < discovered.length && discovered[i] != null && !discovered[i].isBlank()) {
                names[i] = discovered[i];
            } else {
                names[i] = "arg" + i;
            }
        }
        return names;
    }

    private static boolean[] resolveIgnoredParameters(Method invokedMethod, Method specificMethod) {
        Parameter[] specificParams = specificMethod.getParameters();
        if (specificParams.length == 0) {
            return new boolean[0];
        }
        Parameter[] invokedParams = specificMethod.equals(invokedMethod) ? null : invokedMethod.getParameters();
        boolean[] ignored = new boolean[specificParams.length];
        for (int i = 0; i < specificParams.length; i++) {
            boolean specificIgnored = specificParams[i].isAnnotationPresent(LogIgnore.class);
            boolean invokedIgnored = invokedParams != null
                    && i < invokedParams.length
                    && invokedParams[i].isAnnotationPresent(LogIgnore.class);
            ignored[i] = specificIgnored || invokedIgnored;
        }
        return ignored;
    }

    private record MethodClassKey(
            Method method,           // 原始调用方法句柄（可能来自接口）
            Class<?> targetClass     // 剥离代理后缀后的目标实现类
    ) {
    }

    record ResolvedMetadata(
            boolean matched,            // 是否命中日志切面
            Logger logger,              // 目标实现类 Logger
            String methodSignature,     // SimpleName#methodName
            MethodLogLevel level,       // 正常出入口日志级别
            boolean logArgs,            // 是否打印入参
            boolean logResult,          // 是否打印返回值
            boolean voidReturn,         // 是否为 void/Void 返回类型
            String[] parameterNames,    // 预解析参数名数组
            boolean[] ignoredParams     // 参数级 @LogIgnore 并集掩码
    ) {

        static final ResolvedMetadata SKIP = new ResolvedMetadata(
                false, null, null, null, false, false, false, new String[0], new boolean[0]);
    }
}
