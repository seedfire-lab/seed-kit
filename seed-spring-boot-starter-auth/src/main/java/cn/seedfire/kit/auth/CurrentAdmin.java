package cn.seedfire.kit.auth;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * 注入当前 B 端管理员主体（仅允许用于 {@code /admin/**} 端点，要求 {@code ptype == ADMIN} 且 {@code appAuthorized == true}）。
 *
 * @since 0.5.3
 */
@Target(ElementType.PARAMETER)
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface CurrentAdmin {
}
