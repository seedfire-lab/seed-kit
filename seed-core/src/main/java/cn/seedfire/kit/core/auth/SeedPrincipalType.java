package cn.seedfire.kit.core.auth;

/**
 * 星火生态统一主体与操作人类型。
 *
 * <p>同时服务于 {@code SeedGate} 签发的 {@code X-Seed-Context} 身份主体与跨服务审计/内部透传的操作人分类。
 *
 * @since 0.5.3
 */
public enum SeedPrincipalType {

    ADMIN,        // B 端内部员工管理员（SeedAdmin）
    USER,         // C 端自然人用户 / 商户管理员（SeedAuth）
    OPEN_APP,     // 外部开放应用 / MCP 机器主体
    ANONYMOUS,    // 匿名游客态
    SERVICE,      // 生态内部服务（服务间调用，不经网关签发）
    SYSTEM;       // 系统后台任务 / 定时调度（不经网关签发）

    /** 是否为 {@code X-Seed-Context} JWT 合法的网关上下文类型（{@code SERVICE} / {@code SYSTEM} 不经网关签发）。 */
    public boolean isGatewayContextType() {
        return this == ADMIN || this == USER || this == OPEN_APP || this == ANONYMOUS;
    }
}
