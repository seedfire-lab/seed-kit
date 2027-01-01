package cn.seedfire.kit.auth;

import jakarta.servlet.http.HttpServletRequest;

import cn.seedfire.kit.core.auth.SeedActor;

/**
 * 独立模式（{@code seed.auth.mode=STANDALONE}）主体解析 SPI。
 *
 * <p>当 {@code mode=STANDALONE} 时容器中必须存在该 Bean，否则启动期 fail-fast 阻断。
 *
 * @since 0.5.3
 */
@FunctionalInterface
public interface StandalonePrincipalResolver {

    /**
     * 从原始请求中解析当前主体（例如校验本地 HttpOnly Cookie / 本地 Session）。
     *
     * @param request 当前 HTTP 请求
     * @param domain  根据归一化路径判定的期望信任域（{@code USER} / {@code ADMIN} / {@code PUBLIC}）
     * @return 解析到的主体；未登录返回 {@link SeedActor#ANONYMOUS}；凭据非法可抛 {@link SeedAuthException}
     */
    SeedActor resolve(HttpServletRequest request, TrustDomain domain);

    /** 请求归一化路径对应的认证信任域。 */
    enum TrustDomain {
        PUBLIC,    // /public/** 公开免登域（可选登录）
        USER,      // /c/** C 端强认证域
        ADMIN      // /admin/** B 端强认证域
    }
}
