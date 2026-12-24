package cn.seedfire.kit.logging.methodlog;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * 显式为任意 Spring Bean 方法（或类上的全部 {@code public} 方法）开启 {@code Enter} / {@code Exit} 日志切面。
 *
 * <p>默认仅在 {@code seed.logging.method-log.enabled=true} 时生效；若同时标注了 {@link LogIgnore}，
 * {@link LogIgnore} 优先级更高。遵循标准 Spring AOP 代理边界，不拦截同类内部 {@code this.xxx()} 自调用、
 * {@code private} 方法及 {@code final} 类/方法。
 *
 * @since 0.5.1
 */
@Target({ElementType.TYPE, ElementType.METHOD})
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface LogMethod {

    /** 方法日志级别（默认继承全局配置或类/接口上级声明）。 */
    Level level() default Level.INHERIT;

    /** 是否打印入参（默认继承全局配置或类/接口上级声明）。 */
    TriState logArgs() default TriState.INHERIT;

    /** 是否打印返回值（默认继承全局配置或类/接口上级声明）。 */
    TriState logResult() default TriState.INHERIT;

    /** 方法日志级别枚举（内嵌声明避免与 Spring Boot {@code LogLevel} 重名）。 */
    enum Level {
        INHERIT,    // 继承上级注解或全局配置
        DEBUG,      // 以 DEBUG 级别输出
        INFO        // 以 INFO 级别输出
    }

    /** 三态开关枚举，区分显式覆盖与继承默认值。 */
    enum TriState {
        INHERIT,    // 继承上级注解或全局配置
        TRUE,       // 显式开启
        FALSE       // 显式关闭
    }
}
