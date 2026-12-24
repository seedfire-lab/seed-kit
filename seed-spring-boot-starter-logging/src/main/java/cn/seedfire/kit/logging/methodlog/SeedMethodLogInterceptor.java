package cn.seedfire.kit.logging.methodlog;

import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

import org.aopalliance.intercept.MethodInterceptor;
import org.aopalliance.intercept.MethodInvocation;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.aop.support.AopUtils;

import cn.seedfire.kit.logging.methodlog.MethodLogMetadataResolver.ResolvedMetadata;
import cn.seedfire.kit.logging.methodlog.SeedMethodLogProperties.MethodLogLevel;

/**
 * 轻量方法与接口出入口日志拦截器（包私有内部实现，无共享可变请求状态，天然并发与嵌套调用安全）。
 *
 * <p>核心特性：
 * <ul>
 *   <li>严格惰性格式化：目标 {@link Logger} 对应级别未开启时不执行任何序列化，仍记录单调时钟耗时以支持慢调用告警；</li>
 *   <li>固定可解析格式：{@code Enter Class#method [args=...]} 与 {@code Exit Class#method outcome=OK|EXCEPTION elapsedMs=... [result=...]}；</li>
 *   <li>异常出口仅输出异常类型名并原样重抛，不重复打印完整堆栈；元数据解析与格式化异常均安全降级，绝不阻断业务调用。</li>
 * </ul>
 */
final class SeedMethodLogInterceptor implements MethodInterceptor {

    private static final Logger INTERNAL_LOGGER = LoggerFactory.getLogger(SeedMethodLogInterceptor.class);

    private final MethodLogMetadataResolver metadataResolver;    // 与切点共享的元数据解析器
    private final LogPayloadFormatter payloadFormatter;          // 入参/出参脱敏截断格式化器
    private final SeedMethodLogProperties properties;            // 截断上限与慢调用阈值配置
    private final LongSupplier nanoTimeSupplier;                 // 单调时钟源（默认 System::nanoTime，便于单测注入）

    SeedMethodLogInterceptor(
            MethodLogMetadataResolver metadataResolver,
            LogPayloadFormatter payloadFormatter,
            SeedMethodLogProperties properties) {
        this(metadataResolver, payloadFormatter, properties, System::nanoTime);
    }

    SeedMethodLogInterceptor(
            MethodLogMetadataResolver metadataResolver,
            LogPayloadFormatter payloadFormatter,
            SeedMethodLogProperties properties,
            LongSupplier nanoTimeSupplier) {
        this.metadataResolver = Objects.requireNonNull(metadataResolver, "metadataResolver must not be null");
        this.payloadFormatter = Objects.requireNonNull(payloadFormatter, "payloadFormatter must not be null");
        this.properties = Objects.requireNonNull(properties, "properties must not be null");
        this.nanoTimeSupplier = Objects.requireNonNull(nanoTimeSupplier, "nanoTimeSupplier must not be null");
    }

    @Override
    public Object invoke(MethodInvocation invocation) throws Throwable {
        ResolvedMetadata metadata = resolveMetadataSafely(invocation);
        if (!metadata.matched()) {
            return invocation.proceed();
        }

        // 1. 入口日志（惰性检查级别后再格式化入参）
        logEnterSafely(metadata, invocation.getArguments());

        // 2. 执行目标方法并记录单调时钟耗时
        long startNanos = nanoTimeSupplier.getAsLong();
        try {
            Object result = invocation.proceed();
            long elapsedMs = elapsedMillis(startNanos);
            logNormalExitSafely(metadata, elapsedMs, result);
            return result;
        } catch (Throwable ex) {
            long elapsedMs = elapsedMillis(startNanos);
            logExceptionExitSafely(metadata, elapsedMs, ex);
            throw ex;
        }
    }

    private ResolvedMetadata resolveMetadataSafely(MethodInvocation invocation) {
        try {
            Object target = invocation.getThis();
            Class<?> targetClass = target != null
                    ? AopUtils.getTargetClass(target)
                    : invocation.getMethod().getDeclaringClass();
            return metadataResolver.resolve(invocation.getMethod(), targetClass);
        } catch (Exception | StackOverflowError | LinkageError ex) {
            INTERNAL_LOGGER.warn("Method log metadata resolution failed for {}: {}",
                    invocation.getMethod().getName(), ex.getClass().getSimpleName());
            return ResolvedMetadata.SKIP;
        }
    }

    private void logEnterSafely(ResolvedMetadata metadata, Object[] args) {
        Logger logger = metadata.logger();
        EffectiveLevel enterLevel = toEffectiveLevel(metadata.level());
        if (!isEnabled(logger, enterLevel)) {
            return;
        }
        try {
            if (metadata.logArgs() && args != null && args.length > 0) {
                String formattedArgs = payloadFormatter.formatArgs(
                        metadata.parameterNames(),
                        args,
                        metadata.ignoredParams(),
                        properties.getMaxArgBytes());
                logMessage(logger, enterLevel, "Enter {} args={}", metadata.methodSignature(), formattedArgs);
            } else {
                logMessage(logger, enterLevel, "Enter {}", metadata.methodSignature());
            }
        } catch (Exception | StackOverflowError | LinkageError ex) {
            logger.warn("Method log enter formatting failed for {}: {}", metadata.methodSignature(), ex.getClass().getSimpleName());
        }
    }

    private void logNormalExitSafely(ResolvedMetadata metadata, long elapsedMs, Object result) {
        Logger logger = metadata.logger();
        EffectiveLevel exitLevel = resolveExitLevel(metadata.level(), elapsedMs);
        if (!isEnabled(logger, exitLevel)) {
            return;
        }
        try {
            if (metadata.logResult() && !metadata.voidReturn()) {
                String formattedResult = payloadFormatter.formatResult(result, properties.getMaxResultBytes());
                logMessage(
                        logger,
                        exitLevel,
                        "Exit {} outcome=OK elapsedMs={} result={}",
                        metadata.methodSignature(),
                        elapsedMs,
                        formattedResult);
            } else {
                logMessage(
                        logger,
                        exitLevel,
                        "Exit {} outcome=OK elapsedMs={}",
                        metadata.methodSignature(),
                        elapsedMs);
            }
        } catch (Exception | StackOverflowError | LinkageError ex) {
            logger.warn("Method log exit formatting failed for {}: {}", metadata.methodSignature(), ex.getClass().getSimpleName());
        }
    }

    private void logExceptionExitSafely(ResolvedMetadata metadata, long elapsedMs, Throwable thrown) {
        Logger logger = metadata.logger();
        EffectiveLevel exitLevel = resolveExitLevel(metadata.level(), elapsedMs);
        if (!isEnabled(logger, exitLevel)) {
            return;
        }
        try {
            logMessage(
                    logger,
                    exitLevel,
                    "Exit {} outcome=EXCEPTION elapsedMs={} exception={}",
                    metadata.methodSignature(),
                    elapsedMs,
                    thrown.getClass().getSimpleName());
        } catch (Exception | StackOverflowError | LinkageError ex) {
            logger.warn("Method log exception formatting failed for {}: {}", metadata.methodSignature(), ex.getClass().getSimpleName());
        }
    }

    private long elapsedMillis(long startNanos) {
        long elapsedNanos = nanoTimeSupplier.getAsLong() - startNanos;
        return elapsedNanos <= 0L ? 0L : TimeUnit.NANOSECONDS.toMillis(elapsedNanos);
    }

    private EffectiveLevel resolveExitLevel(MethodLogLevel normalLevel, long elapsedMs) {
        long slowErrorMs = properties.getSlowErrorMs();
        if (slowErrorMs > 0 && elapsedMs >= slowErrorMs) {
            return EffectiveLevel.ERROR;
        }
        long slowWarnMs = properties.getSlowWarnMs();
        if (slowWarnMs > 0 && elapsedMs >= slowWarnMs) {
            return EffectiveLevel.WARN;
        }
        return toEffectiveLevel(normalLevel);
    }

    private static EffectiveLevel toEffectiveLevel(MethodLogLevel level) {
        return level == MethodLogLevel.INFO ? EffectiveLevel.INFO : EffectiveLevel.DEBUG;
    }

    private static boolean isEnabled(Logger logger, EffectiveLevel level) {
        return switch (level) {
            case DEBUG -> logger.isDebugEnabled();
            case INFO -> logger.isInfoEnabled();
            case WARN -> logger.isWarnEnabled();
            case ERROR -> logger.isErrorEnabled();
        };
    }

    private static void logMessage(Logger logger, EffectiveLevel level, String format, Object arg1) {
        switch (level) {
            case DEBUG -> logger.debug(format, arg1);
            case INFO -> logger.info(format, arg1);
            case WARN -> logger.warn(format, arg1);
            case ERROR -> logger.error(format, arg1);
        }
    }

    private static void logMessage(Logger logger, EffectiveLevel level, String format, Object arg1, Object arg2) {
        switch (level) {
            case DEBUG -> logger.debug(format, arg1, arg2);
            case INFO -> logger.info(format, arg1, arg2);
            case WARN -> logger.warn(format, arg1, arg2);
            case ERROR -> logger.error(format, arg1, arg2);
        }
    }

    private static void logMessage(
            Logger logger, EffectiveLevel level, String format, Object arg1, Object arg2, Object arg3) {
        switch (level) {
            case DEBUG -> logger.debug(format, arg1, arg2, arg3);
            case INFO -> logger.info(format, arg1, arg2, arg3);
            case WARN -> logger.warn(format, arg1, arg2, arg3);
            case ERROR -> logger.error(format, arg1, arg2, arg3);
        }
    }

    private enum EffectiveLevel {
        DEBUG,    // 调试级别
        INFO,     // 常规级别
        WARN,     // 慢调用告警级别
        ERROR     // 严重慢调用级别
    }
}
