package cn.seedfire.kit.auth;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * 声明式 B 端权限码校验（零 AspectJ，基于 Spring 原生 {@code MethodInterceptor}）。
 *
 * <p>类级别与方法级别同时声明时采用 AND 合并（先校验类级别，再校验方法级别）。
 *
 * @since 0.5.3
 */
@Target({ ElementType.METHOD, ElementType.TYPE })
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface RequiresPermission {

    /** 所需三段式权限码（不可为空，首段须等于 {@code seed.auth.app-code}），如 {@code "seednotify:channel:edit"}。 */
    String[] value();

    /** 多权限码匹配模式：默认 {@link MatchMode#ALL}（全部满足），可选 {@link MatchMode#ANY}（满足其一）。 */
    MatchMode mode() default MatchMode.ALL;

    /** 权限码组合匹配策略。 */
    enum MatchMode {
        ALL,    // 全部权限码均须满足
        ANY     // 满足任意一个权限码即可
    }
}
