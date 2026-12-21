package cn.seedfire.kit.core.auth;

/**
 * 星火生态统一身份认证来源常量（单一事实来源）。
 *
 * <p>对齐全局蓝图「身份认证解耦与统一登录预埋」契约，区分本地账密登录、公网演示态
 * 与远期 {@code SeedAuth} OAuth2/OIDC 统一单点登录来源。
 */
public final class AuthSources {

    /** 业务系统本地账密认证。 */
    public static final String LOCAL = "LOCAL";

    /** 公网只读演示通行证或一键演示会话。 */
    public static final String DEMO = "DEMO";

    /** 远期 {@code SeedAuth} 统一认证中心（OAuth2 / OIDC）。 */
    public static final String SEED_AUTH = "SEED_AUTH";

    private AuthSources() {
    }
}
