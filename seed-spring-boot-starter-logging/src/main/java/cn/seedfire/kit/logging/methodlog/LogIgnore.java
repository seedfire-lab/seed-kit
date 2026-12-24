package cn.seedfire.kit.logging.methodlog;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * 排除类、方法或单个入参的日志输出（适用于文件流、大载荷、高频健康检查或特殊敏感参数）。
 *
 * <p>在接口与实现类并存时采用并集语义：任一侧标注均立即生效；标注在参数上时该参数在日志中渲染为 {@code <ignored>}。
 *
 * @since 0.5.1
 */
@Target({ElementType.TYPE, ElementType.METHOD, ElementType.PARAMETER})
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface LogIgnore {

    /** 可选忽略原因说明（仅用于代码可读性文档，不输出至日志）。 */
    String value() default "";
}
