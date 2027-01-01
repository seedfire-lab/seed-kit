package cn.seedfire.kit.auth;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * 注入当前 C 端用户主体（仅允许用于 {@code /c/**} 或 {@code /public/**} 端点，启动期由 {@code TrustDomainPathGuard} 强校验）。
 *
 * @since 0.5.3
 */
@Target(ElementType.PARAMETER)
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface CurrentUser {

    /**
     * {@code true}（默认）：要求已登录且 {@code ptype == USER}，否则返回 {@code 401 UNAUTHORIZED}（{@code authDomain=USER}）；
     * {@code false}：允许匿名访问（如 {@code /public/**} 差异化展示），参数类型同时支持 {@link SeedUserPrincipal}（未登录注入 {@code null}）
     * 与 {@code Optional<SeedUserPrincipal>}（未登录注入 {@code Optional.empty()}）。
     */
    boolean required() default true;
}
