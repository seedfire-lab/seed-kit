package cn.seedfire.kit.auth;

import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;

import cn.seedfire.kit.core.auth.SeedActor;

/**
 * 当前请求线程认证上下文（由 {@code SeedAuthFilter} 在 {@code try / finally} 中强制绑定与清理）。
 *
 * <p>异步线程严禁依赖 {@link ThreadLocal} 继承，必须显式传递 {@link SeedActor}。
 *
 * @since 0.5.3
 */
public final class SeedAuthContext {

    /** 日志 MDC 中记录内网透传审计操作人的键名（遵循 {@code camelCase} 约定）。 */
    public static final String MDC_INTERNAL_ACTOR = "internalActor";

    private static final Logger log = LoggerFactory.getLogger(SeedAuthContext.class);
    private static final Pattern INTERNAL_ACTOR_PATTERN =
            Pattern.compile("^(admin|user|open|service|system):[A-Za-z0-9_-]{1,64}$");    // 合法审计操作人格式

    private static final ThreadLocal<AuthState> AUTH_STATE = new ThreadLocal<>();

    private SeedAuthContext() {
    }

    /** 返回当前线程主体；未绑定上下文时返回 {@link SeedActor#ANONYMOUS}。 */
    public static SeedActor currentActor() {
        var state = AUTH_STATE.get();
        return state == null ? SeedActor.ANONYMOUS : state.actor();
    }

    /** 返回当前 C 端用户主体视图（非 C 端认证态时返回 {@link Optional#empty()}）。 */
    public static Optional<SeedUserPrincipal> currentUser() {
        var state = AUTH_STATE.get();
        return state == null ? Optional.empty() : Optional.ofNullable(state.userPrincipal());
    }

    /** 返回当前 B 端管理员主体视图（非 B 端认证态时返回 {@link Optional#empty()}）。 */
    public static Optional<SeedAdminPrincipal> currentAdmin() {
        var state = AUTH_STATE.get();
        return state == null ? Optional.empty() : Optional.ofNullable(state.adminPrincipal());
    }

    /**
     * 返回用于出站 {@code /inner/**} 请求的 {@code X-Seed-Internal-Actor} 头值：
     * <ul>
     *   <li>已认证主体：返回 {@link SeedActor#toInternalActorHeader()}（如 {@code "admin:1001"} / {@code "user:01J..."}）；</li>
     *   <li>无上下文（如定时任务、{@code /inner} 内部转发、{@code /hook} 回调）：若传入非空白 {@code fallbackAppCode}，回退 {@code "system:" + fallbackAppCode}；</li>
     *   <li>显式匿名态（或未提供 {@code fallbackAppCode}）：返回 {@code null}（由出站拦截器省略该头，绝不发送 {@code "anonymous"}）。</li>
     * </ul>
     */
    public static String currentInternalActor(String fallbackAppCode) {
        var state = AUTH_STATE.get();
        if (state == null) {
            if (fallbackAppCode == null || fallbackAppCode.isBlank()) {
                return null;
            }
            return "system:" + fallbackAppCode.strip();
        }
        return state.actor().toInternalActorHeader();
    }

    /**
     * 供各服务 {@code /inner/**} 签名过滤器在【验签通过后】绑定上游透传的操作人审计标识到 MDC。
     *
     * <p>强制校验格式 {@code ^(admin|user|open|service|system):[A-Za-z0-9_-]{1,64}$}，非法值直接忽略并打 {@code DEBUG} 日志。
     */
    public static void bindInternalActor(String rawInternalActor) {
        if (rawInternalActor == null || rawInternalActor.isBlank()) {
            return;
        }
        var trimmed = rawInternalActor.strip();
        if (!INTERNAL_ACTOR_PATTERN.matcher(trimmed).matches()) {
            log.debug("[AUTH_INTERNAL_ACTOR] Ignored invalid internal actor header value");
            return;
        }
        MDC.put(MDC_INTERNAL_ACTOR, trimmed);
    }

    /**
     * 绑定基础主体上下文（如显式匿名态或加载管理员权限前的预绑定阶段）。
     *
     * <p>主要供认证过滤器与业务单元测试使用，调用方必须配合 {@code try / finally} 调用 {@link #clear()}。
     */
    public static void bindActor(SeedActor actor) {
        Objects.requireNonNull(actor, "actor must not be null");
        AUTH_STATE.set(new AuthState(actor, null, null));
    }

    /**
     * 绑定 C 端用户主体上下文。
     *
     * <p>主要供认证过滤器与业务单元测试使用，调用方必须配合 {@code try / finally} 调用 {@link #clear()}。
     */
    public static void bindUser(SeedActor actor, SeedUserPrincipal userPrincipal) {
        Objects.requireNonNull(actor, "actor must not be null");
        Objects.requireNonNull(userPrincipal, "userPrincipal must not be null");
        AUTH_STATE.set(new AuthState(actor, userPrincipal, null));
    }

    /**
     * 绑定 B 端管理员主体上下文。
     *
     * <p>主要供认证过滤器与业务单元测试使用，调用方必须配合 {@code try / finally} 调用 {@link #clear()}。
     */
    public static void bindAdmin(SeedActor actor, SeedAdminPrincipal adminPrincipal) {
        Objects.requireNonNull(actor, "actor must not be null");
        Objects.requireNonNull(adminPrincipal, "adminPrincipal must not be null");
        AUTH_STATE.set(new AuthState(actor, null, adminPrincipal));
    }

    /** 清理当前线程认证上下文与审计操作人 MDC（必须由过滤器在 {@code finally} 块中调用，防止线程复用串号）。 */
    public static void clear() {
        AUTH_STATE.remove();
        MDC.remove(MDC_INTERNAL_ACTOR);
    }

    private record AuthState(
            SeedActor actor,                      // 当前请求线程统一主体
            SeedUserPrincipal userPrincipal,      // C 端主体视图（非 C 端为 null）
            SeedAdminPrincipal adminPrincipal     // B 端主体视图（非 B 端为 null）
    ) {
    }
}
