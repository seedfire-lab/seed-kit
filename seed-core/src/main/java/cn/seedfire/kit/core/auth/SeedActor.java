package cn.seedfire.kit.core.auth;

import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * 统一认证主体与审计操作人（纯 JDK 不可变记录，供 {@code SeedGate} 与所有下游服务共享）。
 *
 * <p>所有辅助方法均不以 {@code get}/{@code is} 开头，防止 JSON 序列化时输出多余字段。
 *
 * @since 0.5.3
 */
public record SeedActor(
        SeedPrincipalType type,    // 主体类型（ADMIN / USER / OPEN_APP / ANONYMOUS / SERVICE / SYSTEM）
        String subjectId,          // 管理员 ID / global_user_id / appKey / appCode（ANONYMOUS 为 null）
        String sessionId,          // sess_<ULID>，仅 ADMIN / USER 有效，其余为 null
        Set<String> roles,         // 不可变角色编码集合，默认空集
        String impersonator        // 代操作场景下的实际管理员 ID，可为 null
) {

    /** 全局共享匿名主体常量。 */
    public static final SeedActor ANONYMOUS =
            new SeedActor(SeedPrincipalType.ANONYMOUS, null, null, Set.of(), null);

    public SeedActor {
        Objects.requireNonNull(type, "type must not be null");
        subjectId = normalizeOptional(subjectId);
        sessionId = normalizeOptional(sessionId);
        impersonator = normalizeOptional(impersonator);
        roles = normalizeRoles(roles);

        if (type == SeedPrincipalType.ANONYMOUS) {
            if (subjectId != null || sessionId != null || !roles.isEmpty() || impersonator != null) {
                throw new IllegalArgumentException(
                        "ANONYMOUS actor must not carry subjectId, sessionId, roles, or impersonator");
            }
        } else if (subjectId == null) {
            throw new IllegalArgumentException("subjectId must not be blank for actor type " + type);
        }
    }

    /** 构造轻量 B 端管理员主体。 */
    public static SeedActor admin(String adminId) {
        return new SeedActor(SeedPrincipalType.ADMIN, adminId, null, Set.of(), null);
    }

    /** 构造轻量 C 端用户主体。 */
    public static SeedActor user(String userId) {
        return new SeedActor(SeedPrincipalType.USER, userId, null, Set.of(), null);
    }

    /** 构造轻量开放应用主体。 */
    public static SeedActor openApp(String appKey) {
        return new SeedActor(SeedPrincipalType.OPEN_APP, appKey, null, Set.of(), null);
    }

    /** 构造轻量内部服务主体。 */
    public static SeedActor service(String serviceCode) {
        return new SeedActor(SeedPrincipalType.SERVICE, serviceCode, null, Set.of(), null);
    }

    /** 构造轻量系统任务主体。 */
    public static SeedActor system(String appCode) {
        return new SeedActor(SeedPrincipalType.SYSTEM, appCode, null, Set.of(), null);
    }

    /** 判断当前主体是否已认证（非匿名且具备非空 {@code subjectId}）。 */
    public boolean authenticated() {
        return this.type != SeedPrincipalType.ANONYMOUS && this.subjectId != null;
    }

    /**
     * 生成用于 {@code /inner/**} 审计透传的 {@code X-Seed-Internal-Actor} 头值
     * （如 {@code "admin:1001"}、{@code "user:01J..."}、{@code "system:seedpay"}）。
     *
     * <p>{@link SeedPrincipalType#ANONYMOUS} 返回 {@code null}（严禁将 {@code "anonymous"} 写入审计头污染上游日志）。
     */
    public String toInternalActorHeader() {
        return switch (this.type) {
            case ADMIN -> "admin:" + this.subjectId;
            case USER -> "user:" + this.subjectId;
            case OPEN_APP -> "open:" + this.subjectId;
            case SERVICE -> "service:" + this.subjectId;
            case SYSTEM -> "system:" + this.subjectId;
            case ANONYMOUS -> null;
        };
    }

    private static String normalizeOptional(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.strip();
    }

    private static Set<String> normalizeRoles(Set<String> rawRoles) {
        if (rawRoles == null || rawRoles.isEmpty()) {
            return Set.of();
        }
        Set<String> normalizedSet = new LinkedHashSet<>(rawRoles.size());
        for (String role : rawRoles) {
            if (role == null || role.isBlank()) {
                throw new IllegalArgumentException("roles must not contain null or blank entries");
            }
            normalizedSet.add(role.strip());
        }
        return Set.copyOf(normalizedSet);
    }
}
