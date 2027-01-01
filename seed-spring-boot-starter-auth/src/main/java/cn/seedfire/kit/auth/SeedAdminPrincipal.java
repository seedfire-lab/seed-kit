package cn.seedfire.kit.auth;

import java.util.LinkedHashSet;
import java.util.Set;

import cn.seedfire.kit.core.auth.SeedDataScope;

/**
 * B 端管理员主体视图（通过 {@link CurrentAdmin} 注入至 Controller）。
 *
 * @since 0.5.3
 */
public record SeedAdminPrincipal(
        String adminId,             // 管理员 ID（sub）
        String sessionId,           // 不透明会话 ID（sess_<ULID>，可为 null）
        String appCode,             // 当前服务归属 app_code（来自 seed.auth.app-code）
        Set<String> roles,          // 目标应用下的不可变角色编码集合
        Set<String> permissions,    // 目标应用下的不可变权限码集合（来自 AdminPermissionProvider）
        SeedDataScope dataScope     // 按 appCode 独立计算的中立数据范围
) {

    /** {@code SeedAdmin} 仅针对当前 {@code appCode} 显式下发给应用超管角色的通配权限码。 */
    public static final String APP_SUPER_ADMIN_PERMISSION = "*:*:*";

    public SeedAdminPrincipal {
        if (adminId == null || adminId.isBlank()) {
            throw new IllegalArgumentException("adminId must not be blank");
        }
        if (appCode == null || appCode.isBlank()) {
            throw new IllegalArgumentException("appCode must not be blank");
        }
        adminId = adminId.strip();
        sessionId = (sessionId == null || sessionId.isBlank()) ? null : sessionId.strip();
        appCode = appCode.strip();
        roles = normalizeSet(roles, "roles");
        permissions = normalizeSet(permissions, "permissions");
        dataScope = dataScope == null ? SeedDataScope.SELF : dataScope;
    }

    /**
     * 校验是否具备指定权限码。
     *
     * <p>仅识别 {@code SeedAdmin} 针对当前 {@code appCode} 显式下发给应用超管角色的 {@code "*:*:*"}，
     * 严禁业务侧硬编码跨 App 超管特判。
     */
    public boolean hasPermission(String code) {
        if (code == null || code.isBlank()) {
            return false;
        }
        var targetCode = code.strip();
        return this.permissions.contains(APP_SUPER_ADMIN_PERMISSION)
                || this.permissions.contains(targetCode);
    }

    private static Set<String> normalizeSet(Set<String> raw, String fieldName) {
        if (raw == null || raw.isEmpty()) {
            return Set.of();
        }
        Set<String> normalized = new LinkedHashSet<>(raw.size());
        for (String item : raw) {
            if (item == null || item.isBlank()) {
                throw new IllegalArgumentException(fieldName + " must not contain null or blank entries");
            }
            normalized.add(item.strip());
        }
        return Set.copyOf(normalized);
    }
}
