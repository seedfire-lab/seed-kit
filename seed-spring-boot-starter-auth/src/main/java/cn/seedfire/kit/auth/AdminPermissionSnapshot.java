package cn.seedfire.kit.auth;

import java.util.LinkedHashSet;
import java.util.Set;

import cn.seedfire.kit.core.auth.SeedDataScope;

/**
 * B 端管理员应用权限快照（与 {@code SeedAdminInnerRecords.AdminPermissionsResponse} 字段逐字对齐）。
 *
 * <p>保留 {@code adminId} 与 {@code appCode} 回显字段，用于校验响应与请求的一致性。
 *
 * @since 0.5.3
 */
public record AdminPermissionSnapshot(
        String adminId,             // 回显管理员 ID（须与请求 adminId 一致）
        String appCode,             // 回显应用编码（须与 seed.auth.app-code 一致）
        boolean appAuthorized,      // 是否已开通目标 appCode 访问权限
        Set<String> roles,          // 目标应用下的角色编码不可变集合
        Set<String> permissions,    // 目标应用下的三段式权限码不可变集合
        SeedDataScope dataScope     // 按 appCode 独立计算的中立数据范围
) {

    public AdminPermissionSnapshot {
        if (adminId == null || adminId.isBlank()) {
            throw new IllegalArgumentException("adminId must not be blank");
        }
        if (appCode == null || appCode.isBlank()) {
            throw new IllegalArgumentException("appCode must not be blank");
        }
        adminId = adminId.strip();
        appCode = appCode.strip();
        roles = normalizeSet(roles, "roles");
        permissions = normalizeSet(permissions, "permissions");
        dataScope = dataScope == null ? SeedDataScope.SELF : dataScope;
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
