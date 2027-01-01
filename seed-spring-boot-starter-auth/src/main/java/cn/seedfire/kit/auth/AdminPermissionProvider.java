package cn.seedfire.kit.auth;

/**
 * B 端管理员权限与数据范围提供器 SPI。
 *
 * <p>当 {@code seed.auth.admin-permission.enabled=true} 时自动装配默认远程实现 {@code SeedAdminPermissionClient}；
 * 当 {@code seed.auth.admin-permission.enabled=false}（如 {@code SeedAdmin} 自身或 {@code STANDALONE} 宿主）时，
 * 容器中必须注册自定义 {@link AdminPermissionProvider} Bean，否则启动期 fail-fast 阻断（防止 {@code /admin/**} 漏鉴权）。
 *
 * @since 0.5.3
 */
@FunctionalInterface
public interface AdminPermissionProvider {

    /**
     * 加载指定管理员在当前应用下的权限与数据范围快照。
     *
     * @param adminId   管理员 ID（{@code sub}）
     * @param sessionId 不透明会话 ID（用于本地缓存键，{@code STANDALONE} 无会话 ID 时可为 {@code null}）
     * @param appCode   当前服务固定 {@code app_code}（来自 {@code seed.auth.app-code}）
     * @return 权限快照；权限中心不可达或发生非业务故障时抛 {@link SeedAuthException#authUnavailable}
     */
    AdminPermissionSnapshot load(String adminId, String sessionId, String appCode);
}
