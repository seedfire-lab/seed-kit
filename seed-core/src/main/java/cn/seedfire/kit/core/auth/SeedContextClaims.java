package cn.seedfire.kit.core.auth;

import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * {@code SeedGate} 签发的 {@code X-Seed-Context} Ed25519 JWT 标准载荷契约（纯 JDK 不可变记录）。
 *
 * @since 0.5.3
 */
public record SeedContextClaims(
        String issuer,              // 签发者（固定 "seed-gate"）
        String audience,            // 目标服务 app_code（如 "seedauth" / "seedadmin" / "seedpay"）
        String jwtId,               // 上下文唯一标识 jti（ULID）
        SeedPrincipalType ptype,    // 网关上下文主体类型（仅允许 ADMIN / USER / OPEN_APP / ANONYMOUS）
        String subject,             // 主体标识 sub（ANONYMOUS 时必须为 null）
        String sessionId,           // 不透明会话 ID（sess_<ULID>，可为 null）
        Set<String> roles,          // 目标应用作用域内的不可变角色编码集合，默认空集
        String impersonator,        // 代操作场景下的实际管理员 ID，可为 null
        Instant issuedAt,           // 签发时间（UTC Epoch 秒精度）
        Instant expiresAt           // 过期时间（UTC Epoch 秒精度，默认签发后 60s）
) {

    public SeedContextClaims {
        issuer = requireNonBlank(issuer, "issuer");
        audience = requireNonBlank(audience, "audience");
        jwtId = requireNonBlank(jwtId, "jwtId");
        Objects.requireNonNull(ptype, "ptype must not be null");
        if (!ptype.isGatewayContextType()) {
            throw new IllegalArgumentException("ptype is not a valid gateway context type: " + ptype);
        }

        subject = normalizeOptional(subject);
        sessionId = normalizeOptional(sessionId);
        impersonator = normalizeOptional(impersonator);
        roles = normalizeRoles(roles);

        if (ptype == SeedPrincipalType.ANONYMOUS) {
            if (subject != null || sessionId != null || !roles.isEmpty() || impersonator != null) {
                throw new IllegalArgumentException(
                        "ANONYMOUS claims must not carry subject, sessionId, roles, or impersonator");
            }
        } else if (subject == null) {
            throw new IllegalArgumentException("subject must not be blank for ptype " + ptype);
        }

        Objects.requireNonNull(issuedAt, "issuedAt must not be null");
        Objects.requireNonNull(expiresAt, "expiresAt must not be null");
        if (!expiresAt.isAfter(issuedAt)) {
            throw new IllegalArgumentException("expiresAt must be after issuedAt");
        }
    }

    /** 将网关上下文载荷转换为统一的 {@link SeedActor}。 */
    public SeedActor toActor() {
        if (this.ptype == SeedPrincipalType.ANONYMOUS) {
            return SeedActor.ANONYMOUS;
        }
        return new SeedActor(this.ptype, this.subject, this.sessionId, this.roles, this.impersonator);
    }

    private static String requireNonBlank(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        return value.strip();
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
