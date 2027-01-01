package cn.seedfire.kit.auth;

import cn.seedfire.kit.core.crypto.SeedSignatureHeaders;

/**
 * 星火生态信任域认证协议头常量。
 *
 * @since 0.5.3
 */
public final class SeedAuthHeaders {

    /** {@code SeedGate} 签发的 Ed25519 内部上下文 JWT 请求头。 */
    public static final String CONTEXT_HEADER = "X-Seed-Context";

    /** 内网服务间审计操作人透传头（复用 {@link SeedSignatureHeaders#INTERNAL_ACTOR_HEADER} 单一常量）。 */
    public static final String INTERNAL_ACTOR_HEADER = SeedSignatureHeaders.INTERNAL_ACTOR_HEADER;

    /** {@code DEV_MOCK} 模式可选调试覆盖头：覆盖 C 端用户 ID（仅当 {@code allow-header-override=true} 生效）。 */
    public static final String MOCK_USER_HEADER = "X-Seed-Mock-User";

    /** {@code DEV_MOCK} 模式可选调试覆盖头：覆盖 B 端管理员 ID（仅当 {@code allow-header-override=true} 生效）。 */
    public static final String MOCK_ADMIN_HEADER = "X-Seed-Mock-Admin";

    /** {@code DEV_MOCK} 模式可选调试覆盖头：逗号分隔权限码列表（仅当 {@code allow-header-override=true} 生效）。 */
    public static final String MOCK_PERMISSIONS_HEADER = "X-Seed-Mock-Permissions";

    private SeedAuthHeaders() {
    }
}
