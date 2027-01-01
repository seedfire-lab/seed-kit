package cn.seedfire.kit.auth;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.core.env.Environment;

import cn.seedfire.kit.core.auth.Ed25519ContextJwtCodec;
import cn.seedfire.kit.core.auth.SeedDataScope;

/**
 * 星火生态信任域认证与接入配置属性（前缀 {@code seed.auth}）。
 *
 * @since 0.5.3
 */
@ConfigurationProperties(prefix = "seed.auth")
public class SeedAuthProperties {

    /** 合法应用编码格式（开源通用标识，不强制特定品牌前缀，如 {@code seedpay} / {@code billing} / {@code acme-crm}）。 */
    public static final Pattern APP_CODE_PATTERN = Pattern.compile("^[a-z][a-z0-9_-]{1,31}$");

    private static final Logger log = LoggerFactory.getLogger(SeedAuthProperties.class);
    private static final Duration MIN_JWKS_CACHE_TTL = Duration.ofMinutes(1);           // JWKS 缓存最小 TTL
    private static final Duration MAX_JWKS_CACHE_TTL = Duration.ofHours(24);            // JWKS 缓存最大 TTL
    private static final Duration MAX_CLOCK_SKEW = Duration.ofSeconds(60);              // JWT 验签最大时钟偏移
    private static final Duration MIN_PERMISSION_CACHE_TTL = Duration.ofSeconds(5);     // 权限缓存最小 TTL
    private static final Duration MAX_PERMISSION_CACHE_TTL = Duration.ofMinutes(5);     // 权限缓存最大 TTL
    private static final Duration MIN_HTTP_TIMEOUT = Duration.ofMillis(100);            // 远端拉取最小超时
    private static final Duration MAX_HTTP_TIMEOUT = Duration.ofSeconds(30);            // 远端拉取最大超时

    private boolean enabled = true;                                     // 总开关；关闭时不装配 Filter、PathGuard 与切面
    private AuthMode mode = AuthMode.GATEWAY;                           // 接入模式（GATEWAY / STANDALONE / DEV_MOCK）
    private String appCode;                                             // 当前服务固定 app_code（必填）
    private String cLoginUrl = "/login";                                // C 端 401 响应 data.loginUrl（中性默认值，可按生态覆写如 /hub/login）
    private String adminLoginUrl = "/admin/login";                      // B 端 401 响应 data.loginUrl
    private Gateway gateway = new Gateway();                            // GATEWAY 模式配置
    private AdminPermission adminPermission = new AdminPermission();    // B 端远程权限拉取配置
    private PathGuard pathGuard = new PathGuard();                      // 信任域路径护栏配置
    private DevMock devMock = new DevMock();                            // DEV_MOCK 本地调试配置
    private volatile boolean validated;                                 // 避免多 Bean 装配阶段重复打印校验告警

    /** 启动期 fail-fast 配置合法性与生产安全红线校验（同一实例幂等执行）。 */
    public void validate(Environment environment) {
        if (!this.enabled || this.validated) {
            return;
        }
        if (this.mode == null) {
            throw new IllegalStateException("seed.auth.mode must not be null");
        }
        if (this.appCode == null || !APP_CODE_PATTERN.matcher(this.appCode.strip()).matches()) {
            throw new IllegalStateException(
                    "seed.auth.app-code must match '^[a-z][a-z0-9_-]{1,31}$' (e.g. 'seedpay', 'billing'), actual: '"
                            + this.appCode + "'");
        }
        this.appCode = this.appCode.strip();

        this.cLoginUrl = validateLoginUrl(this.cLoginUrl, "seed.auth.c-login-url");
        this.adminLoginUrl = validateLoginUrl(this.adminLoginUrl, "seed.auth.admin-login-url");

        if (this.mode == AuthMode.DEV_MOCK) {
            validateDevMock(environment);
            this.validated = true;
            return;
        }

        if (this.mode == AuthMode.GATEWAY) {
            validateGateway();
        }
        if (this.adminPermission.isEnabled()) {
            validateAdminPermission();
        }
        this.validated = true;
    }

    private void validateDevMock(Environment environment) {
        if (environment != null) {
            for (String activeProfile : environment.getActiveProfiles()) {
                var normalizedProfile = activeProfile == null ? "" : activeProfile.strip().toLowerCase(Locale.ROOT);
                if ("prod".equals(normalizedProfile) || "production".equals(normalizedProfile)) {
                    throw new IllegalStateException(
                            "seed.auth.mode=DEV_MOCK is strictly forbidden when active profile includes '"
                                    + activeProfile + "'");
                }
            }
        }
        if (this.devMock.getDataScope() == null) {
            throw new IllegalStateException("seed.auth.dev-mock.data-scope must not be null");
        }
        if (this.devMock.isAllowHeaderOverride()) {
            log.warn("[SEED_AUTH_DEV_MOCK] seed.auth.dev-mock.allow-header-override=true is enabled; "
                    + "X-Seed-Mock-* headers can override principal and permissions. NEVER enable outside local dev!");
        }
    }

    private void validateGateway() {
        requireHttpUri(this.gateway.getJwksUri(), "seed.auth.gateway.jwks-uri");
        if (this.gateway.getExpectedIssuer() == null || this.gateway.getExpectedIssuer().isBlank()) {
            throw new IllegalStateException("seed.auth.gateway.expected-issuer must not be blank");
        }
        this.gateway.setExpectedIssuer(this.gateway.getExpectedIssuer().strip());
        requireDurationInRange(
                this.gateway.getJwksCacheTtl(), MIN_JWKS_CACHE_TTL, MAX_JWKS_CACHE_TTL,
                "seed.auth.gateway.jwks-cache-ttl");
        requirePositiveDuration(this.gateway.getJwksRefreshCooldown(), "seed.auth.gateway.jwks-refresh-cooldown");
        requireDurationInRange(
                this.gateway.getClockSkew(), Duration.ZERO, MAX_CLOCK_SKEW,
                "seed.auth.gateway.clock-skew");
    }

    private void validateAdminPermission() {
        requireHttpUri(this.adminPermission.getBaseUrl(), "seed.auth.admin-permission.base-url");
        if (this.adminPermission.getAppKey() == null || this.adminPermission.getAppKey().isBlank()) {
            throw new IllegalStateException(
                    "seed.auth.admin-permission.app-key is required when seed.auth.admin-permission.enabled=true");
        }
        if (this.adminPermission.getSecretKey() == null || this.adminPermission.getSecretKey().isBlank()) {
            throw new IllegalStateException(
                    "seed.auth.admin-permission.secret-key is required when seed.auth.admin-permission.enabled=true");
        }
        requireDurationInRange(
                this.adminPermission.getCacheTtl(), MIN_PERMISSION_CACHE_TTL, MAX_PERMISSION_CACHE_TTL,
                "seed.auth.admin-permission.cache-ttl");
        if (this.adminPermission.getCacheMaxSize() < 1) {
            throw new IllegalStateException(
                    "seed.auth.admin-permission.cache-max-size must be >= 1, actual: "
                            + this.adminPermission.getCacheMaxSize());
        }
        requireDurationInRange(
                this.adminPermission.getTimeout(), MIN_HTTP_TIMEOUT, MAX_HTTP_TIMEOUT,
                "seed.auth.admin-permission.timeout");
    }

    private static String validateLoginUrl(String rawUrl, String propertyName) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new IllegalStateException(propertyName + " must not be blank");
        }
        for (int i = 0; i < rawUrl.length(); i++) {
            char ch = rawUrl.charAt(i);
            if (ch <= 0x1F || ch == 0x7F) {
                throw new IllegalStateException(propertyName + " must not contain control characters");
            }
        }
        var trimmed = rawUrl.strip();
        for (int i = 0; i < trimmed.length(); i++) {
            if (Character.isWhitespace(trimmed.charAt(i))) {
                throw new IllegalStateException(propertyName + " must not contain whitespace: " + rawUrl);
            }
        }
        if (trimmed.startsWith("/")) {
            if (trimmed.length() >= 2 && (trimmed.charAt(1) == '/' || trimmed.charAt(1) == '\\')) {
                throw new IllegalStateException(
                        propertyName + " must be a single-slash relative path or HTTPS URL, actual: " + rawUrl);
            }
            int pathEnd = findQueryOrFragmentStart(trimmed);
            int backslashIdx = trimmed.indexOf('\\');
            if (backslashIdx >= 0 && backslashIdx < pathEnd) {
                throw new IllegalStateException(propertyName + " must not contain backslash in path: " + rawUrl);
            }
            return trimmed;
        }
        int pathEnd = findQueryOrFragmentStart(trimmed);
        int backslashIdx = trimmed.indexOf('\\');
        if (backslashIdx >= 0 && backslashIdx < pathEnd) {
            throw new IllegalStateException(propertyName + " must not contain backslash: " + rawUrl);
        }
        try {
            var uri = URI.create(trimmed);
            var scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            if (!"https".equals(scheme) || uri.getHost() == null || uri.getRawUserInfo() != null
                    || (uri.getRawAuthority() != null && uri.getRawAuthority().indexOf('@') >= 0)) {
                throw new IllegalStateException(
                        propertyName + " must be a relative path starting with '/' or a valid HTTPS URL, actual: "
                                + rawUrl);
            }
            return trimmed;
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException(
                    propertyName + " must be a relative path starting with '/' or a valid HTTPS URL, actual: "
                            + rawUrl, ex);
        }
    }

    private static int findQueryOrFragmentStart(String url) {
        int queryIdx = url.indexOf('?');
        int fragmentIdx = url.indexOf('#');
        if (queryIdx < 0) {
            return fragmentIdx < 0 ? url.length() : fragmentIdx;
        }
        return (fragmentIdx < 0 || queryIdx < fragmentIdx) ? queryIdx : fragmentIdx;
    }

    private static void requireHttpUri(String rawUri, String propertyName) {
        if (rawUri == null || rawUri.isBlank()) {
            throw new IllegalStateException(propertyName + " must not be blank");
        }
        try {
            var uri = URI.create(rawUri.strip());
            var scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            if ((!"http".equals(scheme) && !"https".equals(scheme)) || uri.getHost() == null) {
                throw new IllegalStateException(propertyName + " must be a valid HTTP(S) URI: " + rawUri);
            }
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException(propertyName + " must be a valid HTTP(S) URI: " + rawUri, ex);
        }
    }

    private static void requireDurationInRange(Duration value, Duration min, Duration max, String propertyName) {
        if (value == null || value.compareTo(min) < 0 || value.compareTo(max) > 0) {
            throw new IllegalStateException(
                    propertyName + " must be within [" + min + ", " + max + "], actual: " + value);
        }
    }

    private static void requirePositiveDuration(Duration value, String propertyName) {
        if (value == null || value.isNegative() || value.isZero()) {
            throw new IllegalStateException(propertyName + " must be positive, actual: " + value);
        }
    }

    // ---------- 接入模式与嵌套配置 ----------

    /** 认证接入模式。 */
    public enum AuthMode {
        GATEWAY,       // 生态组网（验签 SeedGate X-Seed-Context）
        STANDALONE,    // 单品独立部署（宿主实现 StandalonePrincipalResolver SPI）
        DEV_MOCK       // 本地开发调试（prod/production 禁止启动）
    }

    /** {@code seed.auth.gateway.*} 配置。 */
    public static class Gateway {

        private String jwksUri = "";                                                       // 网关 JWKS 公钥地址（GATEWAY 模式必填，无硬编码默认）
        private String expectedIssuer = Ed25519ContextJwtCodec.EXPECTED_ISSUER;            // 期望 JWT 签发者 iss（默认 seed-gate，可按需覆盖）
        private Duration jwksCacheTtl = Duration.ofMinutes(10);                            // JWKS 公钥缓存有效期
        private Duration jwksRefreshCooldown = Duration.ofSeconds(30);                     // 未知无效 kid 负缓存与失败退避时长
        private Duration clockSkew = Duration.ofSeconds(10);                               // JWT 验签允许时钟偏移

        public String getJwksUri() {
            return this.jwksUri;
        }

        public void setJwksUri(String jwksUri) {
            this.jwksUri = jwksUri;
        }

        public String getExpectedIssuer() {
            return this.expectedIssuer;
        }

        public void setExpectedIssuer(String expectedIssuer) {
            this.expectedIssuer = expectedIssuer;
        }

        public Duration getJwksCacheTtl() {
            return this.jwksCacheTtl;
        }

        public void setJwksCacheTtl(Duration jwksCacheTtl) {
            this.jwksCacheTtl = jwksCacheTtl;
        }

        public Duration getJwksRefreshCooldown() {
            return this.jwksRefreshCooldown;
        }

        public void setJwksRefreshCooldown(Duration jwksRefreshCooldown) {
            this.jwksRefreshCooldown = jwksRefreshCooldown;
        }

        public Duration getClockSkew() {
            return this.clockSkew;
        }

        public void setClockSkew(Duration clockSkew) {
            this.clockSkew = clockSkew;
        }
    }

    /** {@code seed.auth.admin-permission.*} 配置。 */
    public static class AdminPermission {

        private boolean enabled = true;                                    // 是否启用默认远程权限拉取
        private String baseUrl = "";                                       // 权限中心内网基地址（启用远程拉取时必填，无硬编码默认）
        private String appKey = "";                                        // 调用权限中心 /inner/** 的服务标识（X-Seed-Service-Id）
        private String secretKey = "";                                     // 调用权限中心 /inner/** 的共享密钥
        private Duration cacheTtl = Duration.ofSeconds(60);                // sid + appCode 权限缓存 TTL
        private int cacheMaxSize = 10_000;                                 // 本地权限缓存最大条目数
        private Duration timeout = Duration.ofMillis(1500);                // SeedAdmin 权限拉取超时

        public boolean isEnabled() {
            return this.enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public String getBaseUrl() {
            return this.baseUrl;
        }

        public void setBaseUrl(String baseUrl) {
            this.baseUrl = baseUrl;
        }

        public String getAppKey() {
            return this.appKey;
        }

        public void setAppKey(String appKey) {
            this.appKey = appKey;
        }

        public String getSecretKey() {
            return this.secretKey;
        }

        public void setSecretKey(String secretKey) {
            this.secretKey = secretKey;
        }

        public Duration getCacheTtl() {
            return this.cacheTtl;
        }

        public void setCacheTtl(Duration cacheTtl) {
            this.cacheTtl = cacheTtl;
        }

        public int getCacheMaxSize() {
            return this.cacheMaxSize;
        }

        public void setCacheMaxSize(int cacheMaxSize) {
            this.cacheMaxSize = cacheMaxSize;
        }

        public Duration getTimeout() {
            return this.timeout;
        }

        public void setTimeout(Duration timeout) {
            this.timeout = timeout;
        }
    }

    /** {@code seed.auth.path-guard.*} 配置。 */
    public static class PathGuard {

        private boolean enabled = true;                                                                                   // 是否启用启动期硬校验与运行期越界 404 兜底
        private List<String> excludePatterns = new ArrayList<>(
                List.of("/actuator/health/**", "/actuator/prometheus", "/error", "/.well-known/**"));                     // 豁免 Ant 路径模式
        private InnerSignatureCheck innerSignatureCheck = InnerSignatureCheck.WARN;                                       // /inner/** 漏挂验签检测模式（WARN | FAIL | OFF）

        public boolean isEnabled() {
            return this.enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public List<String> getExcludePatterns() {
            return this.excludePatterns;
        }

        public void setExcludePatterns(List<String> excludePatterns) {
            this.excludePatterns = excludePatterns == null ? new ArrayList<>() : new ArrayList<>(excludePatterns);
        }

        public InnerSignatureCheck getInnerSignatureCheck() {
            return this.innerSignatureCheck;
        }

        public void setInnerSignatureCheck(InnerSignatureCheck innerSignatureCheck) {
            this.innerSignatureCheck = innerSignatureCheck == null ? InnerSignatureCheck.WARN : innerSignatureCheck;
        }

        /** 启动期检测到 {@code /inner/**} 端点但未注册内网签名过滤器时的处理策略。 */
        public enum InnerSignatureCheck {
            WARN,    // 仅打印 WARN 告警（默认）
            FAIL,    // 直接阻断启动（推荐生产高敏环境启用）
            OFF      // 关闭检测
        }
    }

    /** {@code seed.auth.dev-mock.*} 配置。 */
    public static class DevMock {

        private String userId = "dev-user-001";                                            // 本地调试固定 C 端用户 ID
        private String adminId = "1";                                                      // 本地调试固定 B 端管理员 ID
        private List<String> permissions = new ArrayList<>(List.of("*:*:*"));              // 本地调试固定权限码集合
        private SeedDataScope.ScopeType dataScope = SeedDataScope.ScopeType.ALL;           // 本地调试固定数据范围
        private boolean allowHeaderOverride = false;                                       // 是否允许 X-Seed-Mock-* 头临时覆盖（默认关闭）

        public String getUserId() {
            return this.userId;
        }

        public void setUserId(String userId) {
            this.userId = userId;
        }

        public String getAdminId() {
            return this.adminId;
        }

        public void setAdminId(String adminId) {
            this.adminId = adminId;
        }

        public List<String> getPermissions() {
            return this.permissions;
        }

        public void setPermissions(List<String> permissions) {
            this.permissions = permissions == null ? new ArrayList<>() : new ArrayList<>(permissions);
        }

        public SeedDataScope.ScopeType getDataScope() {
            return this.dataScope;
        }

        public void setDataScope(SeedDataScope.ScopeType dataScope) {
            this.dataScope = dataScope;
        }

        public boolean isAllowHeaderOverride() {
            return this.allowHeaderOverride;
        }

        public void setAllowHeaderOverride(boolean allowHeaderOverride) {
            this.allowHeaderOverride = allowHeaderOverride;
        }
    }

    // ---------- Top-level Getters & Setters ----------

    public boolean isEnabled() {
        return this.enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public AuthMode getMode() {
        return this.mode;
    }

    public void setMode(AuthMode mode) {
        this.mode = mode;
    }

    public String getAppCode() {
        return this.appCode;
    }

    public void setAppCode(String appCode) {
        this.appCode = appCode;
    }

    public String getCLoginUrl() {
        return this.cLoginUrl;
    }

    public void setCLoginUrl(String cLoginUrl) {
        this.cLoginUrl = cLoginUrl;
    }

    public String getAdminLoginUrl() {
        return this.adminLoginUrl;
    }

    public void setAdminLoginUrl(String adminLoginUrl) {
        this.adminLoginUrl = adminLoginUrl;
    }

    public Gateway getGateway() {
        return this.gateway;
    }

    public void setGateway(Gateway gateway) {
        this.gateway = gateway == null ? new Gateway() : gateway;
    }

    public AdminPermission getAdminPermission() {
        return this.adminPermission;
    }

    public void setAdminPermission(AdminPermission adminPermission) {
        this.adminPermission = adminPermission == null ? new AdminPermission() : adminPermission;
    }

    public PathGuard getPathGuard() {
        return this.pathGuard;
    }

    public void setPathGuard(PathGuard pathGuard) {
        this.pathGuard = pathGuard == null ? new PathGuard() : pathGuard;
    }

    public DevMock getDevMock() {
        return this.devMock;
    }

    public void setDevMock(DevMock devMock) {
        this.devMock = devMock == null ? new DevMock() : devMock;
    }
}
