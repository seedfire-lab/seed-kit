package cn.seedfire.kit.auth;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * C 端业务主体视图（通过 {@link CurrentUser} 注入至 Controller）。
 *
 * @since 0.5.3
 */
public record SeedUserPrincipal(
        String userId,          // C 端全局用户 ID（global_user_id，ULID）
        String sessionId,       // 不透明会话 ID（sess_<ULID>，可为 null）
        Set<String> roles,      // 不可变角色编码集合，默认空集
        String impersonator     // 代操作场景下的实际管理员 ID，可为 null
) {

    public SeedUserPrincipal {
        if (userId == null || userId.isBlank()) {
            throw new IllegalArgumentException("userId must not be blank");
        }
        userId = userId.strip();
        sessionId = (sessionId == null || sessionId.isBlank()) ? null : sessionId.strip();
        impersonator = (impersonator == null || impersonator.isBlank()) ? null : impersonator.strip();
        roles = normalizeSet(roles);
    }

    private static Set<String> normalizeSet(Set<String> raw) {
        if (raw == null || raw.isEmpty()) {
            return Set.of();
        }
        Set<String> normalized = new LinkedHashSet<>(raw.size());
        for (String item : raw) {
            if (item == null || item.isBlank()) {
                throw new IllegalArgumentException("roles must not contain null or blank entries");
            }
            normalized.add(item.strip());
        }
        return Set.copyOf(normalized);
    }
}
