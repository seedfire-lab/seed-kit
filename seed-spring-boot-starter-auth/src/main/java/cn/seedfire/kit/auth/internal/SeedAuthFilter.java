package cn.seedfire.kit.auth.internal;

import java.io.IOException;
import java.time.Clock;
import java.util.LinkedHashSet;
import java.util.Set;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.web.filter.OncePerRequestFilter;

import cn.seedfire.kit.auth.AdminPermissionProvider;
import cn.seedfire.kit.auth.AdminPermissionSnapshot;
import cn.seedfire.kit.auth.SeedAdminPrincipal;
import cn.seedfire.kit.auth.SeedAuthContext;
import cn.seedfire.kit.auth.SeedAuthException;
import cn.seedfire.kit.auth.SeedAuthHeaders;
import cn.seedfire.kit.auth.SeedAuthProperties;
import cn.seedfire.kit.auth.SeedAuthProperties.AuthMode;
import cn.seedfire.kit.auth.SeedUserPrincipal;
import cn.seedfire.kit.auth.StandalonePrincipalResolver;
import cn.seedfire.kit.auth.StandalonePrincipalResolver.TrustDomain;
import cn.seedfire.kit.core.api.SeedApiException;
import cn.seedfire.kit.core.auth.Ed25519ContextJwtCodec;
import cn.seedfire.kit.core.auth.SeedActor;
import cn.seedfire.kit.core.auth.SeedContextClaims;
import cn.seedfire.kit.core.auth.SeedContextJwtException;
import cn.seedfire.kit.core.auth.SeedDataScope;
import cn.seedfire.kit.core.auth.SeedPrincipalType;

/**
 * 星火生态信任域认证 Servlet 过滤器（动态排在 {@code TraceIdFilter} 之后、{@code DispatcherServlet} 之前）。
 *
 * <p>负责路径安全归一化、按六类信任域前缀分发鉴权、绑定 {@link SeedAuthContext}、
 * 越界路径运行期 {@code 404 NOT_FOUND} 兜底，以及在 {@code finally} 块强制清理上下文与 MDC。
 *
 * @since 0.5.3
 */
public final class SeedAuthFilter extends OncePerRequestFilter implements Ordered {

    private static final Logger log = LoggerFactory.getLogger(SeedAuthFilter.class);

    private final SeedAuthProperties properties;                           // 认证配置属性
    private final JwksKeyCache jwksKeyCache;                               // GATEWAY 模式 JWKS 缓存（非 GATEWAY 为 null）
    private final StandalonePrincipalResolver standaloneResolver;          // STANDALONE 模式主体解析 SPI
    private final AdminPermissionProvider adminPermissionProvider;         // B 端管理员权限提供器 SPI
    private final SeedAuthErrorWriter errorWriter;                         // Filter 层统一 JSON 错误写出器
    private final Clock clock;                                             // 时钟源
    private final int order;                                               // Filter 执行顺序

    public SeedAuthFilter(SeedAuthProperties properties,
                          JwksKeyCache jwksKeyCache,
                          StandalonePrincipalResolver standaloneResolver,
                          AdminPermissionProvider adminPermissionProvider,
                          SeedAuthErrorWriter errorWriter,
                          Clock clock,
                          int order) {
        this.properties = properties;
        this.jwksKeyCache = jwksKeyCache;
        this.standaloneResolver = standaloneResolver;
        this.adminPermissionProvider = adminPermissionProvider;
        this.errorWriter = errorWriter;
        this.clock = clock == null ? Clock.systemUTC() : clock;
        this.order = order;
    }

    @Override
    public int getOrder() {
        return this.order;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        try {
            authenticateAndDispatch(request, response, filterChain);
        } catch (SeedApiException ex) {
            this.errorWriter.write(request, response, ex);
        } finally {
            SeedAuthContext.clear();
        }
    }

    // ---------- 信任域分发主干 ----------

    private void authenticateAndDispatch(HttpServletRequest request,
                                         HttpServletResponse response,
                                         FilterChain filterChain) throws ServletException, IOException {
        // 1. 归一化后端路径并拦截路径穿越 / 编码分隔符 / 矩阵参数绕过
        var normalizedPath = PathNormalizer.normalizeAndValidate(request);

        // 2. 豁免路径（健康检查、Prometheus、/error、/.well-known/** 等）直接放行
        if (PathNormalizer.matchesAnyPattern(normalizedPath, this.properties.getPathGuard().getExcludePatterns())) {
            filterChain.doFilter(request, response);
            return;
        }

        // 3. 按六类信任域前缀执行对应认证策略
        if (PathNormalizer.matchesPrefix(normalizedPath, "/public")) {
            handlePublicDomain(request, response);
            filterChain.doFilter(request, response);
            return;
        }
        if (PathNormalizer.matchesPrefix(normalizedPath, "/c")) {
            handleUserDomain(request);
            filterChain.doFilter(request, response);
            return;
        }
        if (PathNormalizer.matchesPrefix(normalizedPath, "/admin")) {
            handleAdminDomain(request);
            filterChain.doFilter(request, response);
            return;
        }
        if (PathNormalizer.matchesPrefix(normalizedPath, "/open")
                || PathNormalizer.matchesPrefix(normalizedPath, "/hook")
                || PathNormalizer.matchesPrefix(normalizedPath, "/inner")) {
            // /open、/hook、/inner 由各自验签过滤链负责，此处不绑定主体也不预读 X-Seed-Internal-Actor
            filterChain.doFilter(request, response);
            return;
        }

        // 4. 运行期越界路径 404 兜底（受 path-guard.enabled 控制）
        if (this.properties.getPathGuard().isEnabled()) {
            throw SeedApiException.notFound("Resource not found");
        }
        filterChain.doFilter(request, response);
    }

    // ---------- /public/** 信任域 ----------

    private void handlePublicDomain(HttpServletRequest request, HttpServletResponse response) {
        SeedActor actor = switch (this.properties.getMode()) {
            case GATEWAY -> resolveGatewayPublicActor(request, response);
            case STANDALONE -> resolveStandaloneActor(request, TrustDomain.PUBLIC);
            case DEV_MOCK -> resolveDevMockPublicActor(request);
        };

        if (actor == null || actor.type() == SeedPrincipalType.ANONYMOUS) {
            SeedAuthContext.bindActor(SeedActor.ANONYMOUS);
            return;
        }
        if (actor.type() != SeedPrincipalType.USER) {
            throw SeedAuthException.unauthorized(
                    "USER", this.properties.getCLoginUrl(), "Principal type not allowed for public domain");
        }
        SeedAuthContext.bindUser(actor, toUserPrincipal(actor));
    }

    private SeedActor resolveGatewayPublicActor(HttpServletRequest request, HttpServletResponse response) {
        var rawContextToken = request.getHeader(SeedAuthHeaders.CONTEXT_HEADER);
        if (rawContextToken == null || rawContextToken.isBlank()) {
            return SeedActor.ANONYMOUS;
        }
        var verifyResult = verifyGatewayToken(rawContextToken, "USER", this.properties.getCLoginUrl(), true);
        if (verifyResult.degradedAnonymous()) {
            if (verifyResult.expiredHint()) {
                response.setHeader(SeedAuthHeaders.AUTH_HINT_HEADER, SeedAuthHeaders.AUTH_HINT_EXPIRED);
            }
            return SeedActor.ANONYMOUS;
        }
        var claims = verifyResult.claims();
        if (claims.ptype() != SeedPrincipalType.USER && claims.ptype() != SeedPrincipalType.ANONYMOUS) {
            throw SeedAuthException.unauthorized(
                    "USER", this.properties.getCLoginUrl(), "Principal type not allowed for public domain");
        }
        return claims.toActor();
    }

    private SeedActor resolveDevMockPublicActor(HttpServletRequest request) {
        if (this.properties.getDevMock().isAllowHeaderOverride()) {
            var overrideUser = request.getHeader(SeedAuthHeaders.MOCK_USER_HEADER);
            if (overrideUser != null && !overrideUser.isBlank()) {
                return SeedActor.user(overrideUser.strip());
            }
        }
        return SeedActor.ANONYMOUS;
    }

    // ---------- /c/** 信任域 ----------

    private void handleUserDomain(HttpServletRequest request) {
        SeedActor actor = switch (this.properties.getMode()) {
            case GATEWAY -> resolveGatewayRequiredActor(request, SeedPrincipalType.USER, "USER", this.properties.getCLoginUrl());
            case STANDALONE -> resolveStandaloneActor(request, TrustDomain.USER);
            case DEV_MOCK -> resolveDevMockUserActor(request);
        };

        if (actor == null || actor.type() != SeedPrincipalType.USER || !actor.authenticated()) {
            throw SeedAuthException.unauthorized("USER", this.properties.getCLoginUrl(), "User authentication required");
        }
        SeedAuthContext.bindUser(actor, toUserPrincipal(actor));
    }

    private SeedActor resolveDevMockUserActor(HttpServletRequest request) {
        var userId = this.properties.getDevMock().getUserId();
        if (this.properties.getDevMock().isAllowHeaderOverride()) {
            var overrideUser = request.getHeader(SeedAuthHeaders.MOCK_USER_HEADER);
            if (overrideUser != null && !overrideUser.isBlank()) {
                userId = overrideUser.strip();
            }
        }
        return SeedActor.user(userId);
    }

    // ---------- /admin/** 信任域 ----------

    private void handleAdminDomain(HttpServletRequest request) {
        if (this.properties.getMode() == AuthMode.DEV_MOCK) {
            bindDevMockAdmin(request);
            return;
        }

        SeedActor actor = switch (this.properties.getMode()) {
            case GATEWAY -> resolveGatewayRequiredActor(
                    request, SeedPrincipalType.ADMIN, "ADMIN", this.properties.getAdminLoginUrl());
            case STANDALONE -> resolveStandaloneActor(request, TrustDomain.ADMIN);
            case DEV_MOCK -> throw new IllegalStateException("Unreachable DEV_MOCK branch");
        };

        if (actor == null || actor.type() != SeedPrincipalType.ADMIN || !actor.authenticated()) {
            throw SeedAuthException.unauthorized(
                    "ADMIN", this.properties.getAdminLoginUrl(), "Admin authentication required");
        }

        // 执行时序铁律：先绑定基础 SeedActor，再调用 AdminPermissionProvider（使出站请求携带 admin:<id>）
        SeedAuthContext.bindActor(actor);

        var snapshot = loadAdminPermissionsSafely(actor);
        if (!snapshot.appAuthorized()) {
            throw SeedAuthException.appForbidden(this.properties.getAppCode());
        }

        var mergedRoles = mergeRoles(actor.roles(), snapshot.roles());
        var adminPrincipal = new SeedAdminPrincipal(
                actor.subjectId(),
                actor.sessionId(),
                this.properties.getAppCode(),
                mergedRoles,
                snapshot.permissions(),
                snapshot.dataScope());
        SeedAuthContext.bindAdmin(actor, adminPrincipal);
    }

    private AdminPermissionSnapshot loadAdminPermissionsSafely(SeedActor actor) {
        AdminPermissionSnapshot snapshot;
        try {
            snapshot = this.adminPermissionProvider.load(
                    actor.subjectId(), actor.sessionId(), this.properties.getAppCode());
        } catch (SeedAuthException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw SeedAuthException.authUnavailable("Failed to load admin permissions", ex);
        }
        if (snapshot == null
                || !actor.subjectId().equals(snapshot.adminId())
                || !this.properties.getAppCode().equals(snapshot.appCode())) {
            throw SeedAuthException.authUnavailable("Invalid or mismatched admin permission snapshot", null);
        }
        return snapshot;
    }

    private void bindDevMockAdmin(HttpServletRequest request) {
        var devMock = this.properties.getDevMock();
        var adminId = devMock.getAdminId();
        Set<String> permissions = new LinkedHashSet<>(devMock.getPermissions());

        if (devMock.isAllowHeaderOverride()) {
            var overrideAdmin = request.getHeader(SeedAuthHeaders.MOCK_ADMIN_HEADER);
            if (overrideAdmin != null && !overrideAdmin.isBlank()) {
                adminId = overrideAdmin.strip();
            }
            var overridePerms = request.getHeader(SeedAuthHeaders.MOCK_PERMISSIONS_HEADER);
            if (overridePerms != null) {
                permissions = parseCommaSeparated(overridePerms);
            }
        }

        var actor = SeedActor.admin(adminId);
        var dataScope = new SeedDataScope(devMock.getDataScope(), Set.of());
        var adminPrincipal = new SeedAdminPrincipal(
                adminId, null, this.properties.getAppCode(), Set.of(), permissions, dataScope);
        SeedAuthContext.bindAdmin(actor, adminPrincipal);
    }

    // ---------- GATEWAY / STANDALONE 共用解析逻辑 ----------

    private SeedActor resolveGatewayRequiredActor(HttpServletRequest request,
                                                  SeedPrincipalType expectedType,
                                                  String authDomain,
                                                  String loginUrl) {
        var rawContextToken = request.getHeader(SeedAuthHeaders.CONTEXT_HEADER);
        if (rawContextToken == null || rawContextToken.isBlank()) {
            throw SeedAuthException.unauthorized(authDomain, loginUrl, "Missing authentication context");
        }
        var verifyResult = verifyGatewayToken(rawContextToken, authDomain, loginUrl, false);
        var claims = verifyResult.claims();
        if (claims.ptype() != expectedType) {
            throw SeedAuthException.unauthorized(authDomain, loginUrl, "Principal type mismatch for domain");
        }
        return claims.toActor();
    }

    private GatewayVerifyResult verifyGatewayToken(String rawToken,
                                                   String authDomain,
                                                   String loginUrl,
                                                   boolean degradeAnonymousOnJwksUnavailable) {
        String keyId;
        try {
            keyId = Ed25519ContextJwtCodec.extractKeyId(rawToken);
        } catch (SeedContextJwtException ex) {
            throw SeedAuthException.unauthorized(authDomain, loginUrl, "Invalid authentication context");
        }

        var keyResolution = this.jwksKeyCache.resolveKey(keyId);
        if (keyResolution.status() == JwksKeyCache.Status.UNAVAILABLE) {
            if (degradeAnonymousOnJwksUnavailable) {
                log.warn("[SEED_AUTH_PUBLIC_DEGRADE] JWKS unavailable on /public request; degrading to anonymous");
                return GatewayVerifyResult.degraded();
            }
            throw SeedAuthException.authUnavailable("Gateway JWKS service unavailable", null);
        }
        if (keyResolution.status() == JwksKeyCache.Status.UNKNOWN_KID) {
            throw SeedAuthException.unauthorized(authDomain, loginUrl, "Unknown signing key id");
        }

        try {
            var claims = Ed25519ContextJwtCodec.verify(
                    rawToken,
                    keyResolution.publicKey(),
                    this.properties.getGateway().getExpectedIssuer(),
                    this.properties.getAppCode(),
                    this.clock,
                    this.properties.getGateway().getClockSkew());
            return GatewayVerifyResult.verified(claims);
        } catch (SeedContextJwtException ex) {
            if (degradeAnonymousOnJwksUnavailable && ex.reason() == SeedContextJwtException.Reason.EXPIRED) {
                log.debug("[SEED_AUTH_PUBLIC_EXPIRED] Expired context JWT on /public request; degrading to anonymous");
                return GatewayVerifyResult.expiredAnonymous();
            }
            throw SeedAuthException.unauthorized(authDomain, loginUrl, "Invalid or expired authentication context");
        }
    }

    private SeedActor resolveStandaloneActor(HttpServletRequest request, TrustDomain domain) {
        try {
            return this.standaloneResolver.resolve(request, domain);
        } catch (SeedApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw SeedAuthException.authUnavailable("Standalone authentication resolver failed", ex);
        }
    }

    private static SeedUserPrincipal toUserPrincipal(SeedActor actor) {
        return new SeedUserPrincipal(actor.subjectId(), actor.sessionId(), actor.roles(), actor.impersonator());
    }

    private static Set<String> mergeRoles(Set<String> actorRoles, Set<String> snapshotRoles) {
        if (actorRoles.isEmpty()) {
            return snapshotRoles;
        }
        if (snapshotRoles.isEmpty()) {
            return actorRoles;
        }
        Set<String> merged = new LinkedHashSet<>(actorRoles.size() + snapshotRoles.size());
        merged.addAll(actorRoles);
        merged.addAll(snapshotRoles);
        return Set.copyOf(merged);
    }

    private static Set<String> parseCommaSeparated(String raw) {
        if (raw == null || raw.isBlank()) {
            return Set.of();
        }
        Set<String> result = new LinkedHashSet<>();
        for (String part : raw.split(",")) {
            if (!part.isBlank()) {
                result.add(part.strip());
            }
        }
        return Set.copyOf(result);
    }

    private record GatewayVerifyResult(
            SeedContextClaims claims,       // 验签通过的上下文载荷
            boolean degradedAnonymous,      // /public 域降级匿名标记（JWKS 不可达或凭证过期）
            boolean expiredHint             // 是否需回写 X-Seed-Auth-Hint: expired
    ) {
        static GatewayVerifyResult verified(SeedContextClaims claims) {
            return new GatewayVerifyResult(claims, false, false);
        }

        static GatewayVerifyResult degraded() {
            return new GatewayVerifyResult(null, true, false);
        }

        static GatewayVerifyResult expiredAnonymous() {
            return new GatewayVerifyResult(null, true, true);
        }
    }
}
