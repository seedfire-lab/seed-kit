package cn.seedfire.kit.auth;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * 显式声明某 {@code /admin/**} 写接口（{@code POST}/{@code PUT}/{@code PATCH}/{@code DELETE}）
 * 仅需已认证管理员身份而无需具体权限码（专用于 {@code logout}、修改个人密码等所有已登录管理员天然可调的接口），
 * 使启动期 {@code TrustDomainPathGuard} 予以放行。
 *
 * @since 0.5.3
 */
@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface PermitAuthenticatedAdmin {
}
