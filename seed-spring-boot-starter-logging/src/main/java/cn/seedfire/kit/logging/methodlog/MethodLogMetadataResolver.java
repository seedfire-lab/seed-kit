package cn.seedfire.kit.logging.methodlog;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Parameter;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.aop.support.AopUtils;
import org.springframework.core.DefaultParameterNameDiscoverer;
import org.springframework.core.ParameterNameDiscoverer;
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
 * 并统一保证在 JDK 动态代理与默认 CGLIB 代理两种模式下行为完全一致：
 * <ul>
 *   <li>排除 {@link Object} 方法、合成/桥接方法以及不可代理的 {@code private}/{@code static} 方法；</li>
 *   <li>{@link LogIgnore} 在类型层级、实现方法、父类/接口覆写方法及参数位置上采用并集语义（任一侧声明即生效）；</li>
 *   <li>{@link LogMethod} 按「实现类方法 &gt; 调用/接口/父类覆写方法 &gt; 类型层级 &gt; Controller 默认」逐级回退解析；</li>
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
        if (isExcludedMethod(invokedMethod)) {
            return ResolvedMetadata.SKIP;
        }
        Method specificMethod = AopUtils.getMostSpecificMethod(invokedMethod, userClass);
        if (isExcludedMethod(specificMethod)) {
            return ResolvedMetadata.SKIP;
        }

        // 收集该实现方法对应的全部接口/父类覆写声明（同时覆盖 JDK 动态代理与 CGLIB 代理）
        List<Method> overriddenMethods = findOverriddenMethods(invokedMethod, specificMethod, userClass);

        // 1. @LogIgnore 并集语义：类层级、实现方法或任一接口/父类覆写方法标注即跳过
        if (isIgnored(specificMethod, overriddenMethods, userClass)) {
            return ResolvedMetadata.SKIP;
        }

        // 2. 按优先级解析 @LogMethod（实现方法 > 接口/父类覆写方法 > 类/接口层级）
        boolean isPublic = Modifier.isPublic(specificMethod.getModifiers());
        LogMethod specificAnnotation = findDirectLogMethod(specificMethod);
        LogMethod overriddenAnnotation = findOverriddenLogMethod(specificMethod, overriddenMethods);
        LogMethod typeAnnotation = isPublic ? findTypeLogMethod(userClass) : null;

        boolean hasExplicitLogMethod = specificAnnotation != null
                || overriddenAnnotation != null
                || typeAnnotation != null;
        boolean isControllerPublicMethod = isPublic && isControllerType(userClass);
        boolean matchedController = isControllerPublicMethod && properties.isControllerEnabled();
        if (!hasExplicitLogMethod && !matchedController) {
            return ResolvedMetadata.SKIP;
        }

        // 3. 合并最终生效级别、入参/出参开关与参数预计算元数据（Controller 公共方法微调注解仍继承 controller-level）
        MethodLogLevel defaultLevel = isControllerPublicMethod
                ? properties.getControllerLevel()
                : properties.getMethodLevel();
        MethodLogLevel effectiveLevel = resolveLevel(specificAnnotation, overriddenAnnotation, typeAnnotation, defaultLevel);
        boolean effectiveLogArgs = resolveToggle(
                specificAnnotation != null ? specificAnnotation.logArgs() : TriState.INHERIT,
                overriddenAnnotation != null ? overriddenAnnotation.logArgs() : TriState.INHERIT,
                typeAnnotation != null ? typeAnnotation.logArgs() : TriState.INHERIT,
                properties.isLogArgs());
        boolean effectiveLogResult = resolveToggle(
                specificAnnotation != null ? specificAnnotation.logResult() : TriState.INHERIT,
                overriddenAnnotation != null ? overriddenAnnotation.logResult() : TriState.INHERIT,
                typeAnnotation != null ? typeAnnotation.logResult() : TriState.INHERIT,
                properties.isLogResult());

        String[] parameterNames = resolveParameterNames(specificMethod, overriddenMethods);
        boolean[] ignoredParams = resolveIgnoredParameters(specificMethod, overriddenMethods);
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

    private static boolean isExcludedMethod(Method method) {
        int modifiers = method.getModifiers();
        return method.getDeclaringClass() == Object.class
                || method.isSynthetic()
                || method.isBridge()
                || Modifier.isPrivate(modifiers)
                || Modifier.isStatic(modifiers);
    }

    private static List<Method> findOverriddenMethods(Method invokedMethod, Method specificMethod, Class<?> userClass) {
        List<Method> overridden = new ArrayList<>(2);
        if (!specificMethod.equals(invokedMethod)) {
            overridden.add(invokedMethod);
        }

        String methodName = specificMethod.getName();
        Class<?>[] parameterTypes = specificMethod.getParameterTypes();

        // 扫描父类覆写方法
        for (Class<?> superClass = userClass.getSuperclass();
                superClass != null && superClass != Object.class;
                superClass = superClass.getSuperclass()) {
            Method superMethod = ClassUtils.getMethodIfAvailable(superClass, methodName, parameterTypes);
            if (superMethod != null && !superMethod.equals(specificMethod) && !overridden.contains(superMethod)) {
                overridden.add(superMethod);
            }
        }

        // 扫描全部实现接口（含多级继承接口），确保 CGLIB 默认模式下接口契约注解同样生效
        Set<Class<?>> interfaces = ClassUtils.getAllInterfacesForClassAsSet(userClass);
        for (Class<?> iface : interfaces) {
            Method ifaceMethod = ClassUtils.getMethodIfAvailable(iface, methodName, parameterTypes);
            if (ifaceMethod != null && !ifaceMethod.equals(specificMethod) && !overridden.contains(ifaceMethod)) {
                overridden.add(ifaceMethod);
            }
        }
        return overridden;
    }

    private static boolean isIgnored(Method specificMethod, List<Method> overriddenMethods, Class<?> userClass) {
        if (MergedAnnotations.from(userClass, SearchStrategy.TYPE_HIERARCHY).isPresent(LogIgnore.class)) {
            return true;
        }
        if (MergedAnnotations.from(specificMethod, SearchStrategy.TYPE_HIERARCHY).isPresent(LogIgnore.class)) {
            return true;
        }
        for (Method overridden : overriddenMethods) {
            if (MergedAnnotations.from(overridden, SearchStrategy.TYPE_HIERARCHY).isPresent(LogIgnore.class)) {
                return true;
            }
        }
        return false;
    }

    private static LogMethod findDirectLogMethod(Method method) {
        MergedAnnotation<LogMethod> direct = MergedAnnotations.from(method, SearchStrategy.DIRECT).get(LogMethod.class);
        return direct.isPresent() ? direct.synthesize() : null;
    }

    private static LogMethod findOverriddenLogMethod(Method specificMethod, List<Method> overriddenMethods) {
        for (Method overridden : overriddenMethods) {
            LogMethod direct = findDirectLogMethod(overridden);
            if (direct != null) {
                return direct;
            }
        }
        MergedAnnotation<LogMethod> hierarchy = MergedAnnotations.from(specificMethod, SearchStrategy.TYPE_HIERARCHY)
                .get(LogMethod.class);
        return hierarchy.isPresent() ? hierarchy.synthesize() : null;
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
            LogMethod overridden,
            LogMethod typeLevel,
            MethodLogLevel defaultLevel) {
        MethodLogLevel fromSpecific = toMethodLogLevel(specific);
        if (fromSpecific != null) {
            return fromSpecific;
        }
        MethodLogLevel fromOverridden = toMethodLogLevel(overridden);
        if (fromOverridden != null) {
            return fromOverridden;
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

    private static boolean resolveToggle(TriState specific, TriState overridden, TriState typeLevel, boolean defaultValue) {
        if (specific != TriState.INHERIT) {
            return specific == TriState.TRUE;
        }
        if (overridden != TriState.INHERIT) {
            return overridden == TriState.TRUE;
        }
        if (typeLevel != TriState.INHERIT) {
            return typeLevel == TriState.TRUE;
        }
        return defaultValue;
    }

    private static String[] resolveParameterNames(Method specificMethod, List<Method> overriddenMethods) {
        int count = specificMethod.getParameterCount();
        if (count == 0) {
            return new String[0];
        }
        String[] discovered = PARAMETER_NAME_DISCOVERER.getParameterNames(specificMethod);
        if (discovered == null) {
            for (Method overridden : overriddenMethods) {
                discovered = PARAMETER_NAME_DISCOVERER.getParameterNames(overridden);
                if (discovered != null) {
                    break;
                }
            }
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

    private static boolean[] resolveIgnoredParameters(Method specificMethod, List<Method> overriddenMethods) {
        Parameter[] specificParams = specificMethod.getParameters();
        if (specificParams.length == 0) {
            return new boolean[0];
        }
        boolean[] ignored = new boolean[specificParams.length];
        for (int i = 0; i < specificParams.length; i++) {
            if (specificParams[i].isAnnotationPresent(LogIgnore.class)) {
                ignored[i] = true;
            }
        }
        for (Method overridden : overriddenMethods) {
            Parameter[] overriddenParams = overridden.getParameters();
            int limit = Math.min(ignored.length, overriddenParams.length);
            for (int i = 0; i < limit; i++) {
                if (overriddenParams[i].isAnnotationPresent(LogIgnore.class)) {
                    ignored[i] = true;
                }
            }
        }
        return ignored;
    }

    private record MethodClassKey(
            Method method,           // 原始调用方法句柄（可能来自接口或实现类）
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
