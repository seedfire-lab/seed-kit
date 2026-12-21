package cn.seedfire.kit.core.auth;

import java.time.Instant;
import java.util.Locale;

/**
 * 星火生态统一认证身份上下文（纯 JDK 不可变记录，零 Web 框架依赖）。
 *
 * <p>使用 {@code String subjectId} 同时兼容自增数值主键（如 {@code "1001"}）、本地账号名（如 {@code "admin"}）
 * 及远期 {@code SeedAuth} OIDC {@code sub}（UUID），并通过 {@code authSource} 预留统一单点登录扩展位。
 *
 * <p>所有辅助方法均不以 {@code get}/{@code is} 开头，防止 JSON 序列化时输出多余字段。
 *
 * @param subjectId  主体唯一标识（非空白）
 * @param username   登录用户名（非空白）
 * @param role       角色编码（非空白，自动归一化为大写）
 * @param authSource 认证来源（空或空白默认回退为 {@link AuthSources#LOCAL}，自动归一化为大写）
 * @param tokenId    可选令牌唯一标识（JWT {@code jti}，非 JWT 场景可为 {@code null}）
 * @param issuedAt   可选签发时间（UTC {@link Instant}，可为 {@code null}）
 * @param expireAt   可选过期时间（UTC {@link Instant}，可为 {@code null}；与 {@code issuedAt} 同时非空时不可早于 {@code issuedAt}）
 */
public record AuthPrincipal(
        String subjectId,
        String username,
        String role,
        String authSource,
        String tokenId,
        Instant issuedAt,
        Instant expireAt
) {

    public AuthPrincipal {
        subjectId = requireNonBlank(subjectId, "subjectId");
        username = requireNonBlank(username, "username");
        role = requireNonBlank(role, "role").toUpperCase(Locale.ROOT);
        authSource = (authSource == null || authSource.isBlank())
                ? AuthSources.LOCAL
                : authSource.strip().toUpperCase(Locale.ROOT);
        tokenId = (tokenId == null || tokenId.isBlank()) ? null : tokenId.strip();
        if (issuedAt != null && expireAt != null && expireAt.isBefore(issuedAt)) {
            throw new IllegalArgumentException("expireAt must not be before issuedAt");
        }
    }

    /** 构造不含令牌元数据的轻量身份主体（适用于本地测试或非 JWT 场景）。 */
    public static AuthPrincipal of(String subjectId, String username, String role, String authSource) {
        return new AuthPrincipal(subjectId, username, role, authSource, null, null, null);
    }

    /** 判断当前主体是否拥有指定角色（大小写不敏感）。 */
    public boolean hasRole(String expectedRole) {
        if (expectedRole == null || expectedRole.isBlank()) {
            return false;
        }
        return this.role.equals(expectedRole.strip().toUpperCase(Locale.ROOT));
    }

    /** 判断当前主体是否为只读演示角色（{@code VIEWER}）。 */
    public boolean viewer() {
        return hasRole("VIEWER");
    }

    /** 判断当前主体是否为管理员角色（{@code ADMIN}）。 */
    public boolean admin() {
        return hasRole("ADMIN");
    }

    private static String requireNonBlank(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        return value.strip();
    }
}
