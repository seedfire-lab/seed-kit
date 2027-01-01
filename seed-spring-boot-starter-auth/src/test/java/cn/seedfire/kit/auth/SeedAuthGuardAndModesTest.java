package cn.seedfire.kit.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Optional;
import java.util.Set;

import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import cn.seedfire.kit.auth.internal.SeedAuthFilter;
import cn.seedfire.kit.core.api.ApiResponse;
import cn.seedfire.kit.core.auth.SeedActor;
import cn.seedfire.kit.core.auth.SeedDataScope;
import cn.seedfire.kit.web.exception.SeedWebExceptionAutoConfiguration;
import cn.seedfire.kit.web.response.SeedWebResponseAutoConfiguration;
import cn.seedfire.kit.web.signature.AbstractOpenApiSignatureFilter;
import cn.seedfire.kit.web.trace.SeedWebTraceAutoConfiguration;
import cn.seedfire.kit.web.trace.TraceIdFilter;

class SeedAuthGuardAndModesTest {

    private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(
                    JacksonAutoConfiguration.class,
                    WebMvcAutoConfiguration.class,
                    SeedWebTraceAutoConfiguration.class,
                    SeedWebResponseAutoConfiguration.class,
                    SeedWebExceptionAutoConfiguration.class,
                    SeedAuthAutoConfiguration.class));

    @AfterEach
    void cleanup() {
        SeedAuthContext.clear();
        MDC.clear();
    }

    @Test
    void startupFailFastBlocksProdDevMockInvalidAppCodeMissingStandaloneResolverAndMissingPermissionProvider() {
        // 1. DEV_MOCK blocked under prod / production profiles
        contextRunner
                .withPropertyValues(
                        "spring.profiles.active=prod",
                        "seed.auth.mode=DEV_MOCK",
                        "seed.auth.app-code=seedpay")
                .run(context -> assertThat(context).hasFailed()
                        .getFailure().hasStackTraceContaining("DEV_MOCK"));

        contextRunner
                .withPropertyValues(
                        "spring.profiles.active=production",
                        "seed.auth.mode=DEV_MOCK",
                        "seed.auth.app-code=seedpay")
                .run(context -> assertThat(context).hasFailed()
                        .getFailure().hasStackTraceContaining("DEV_MOCK"));

        // 2. Invalid app-code (missing / too short / uppercase / digit-leading / colon) blocked; generic non-seed codes allowed
        for (String badCode : new String[] { "", "a", "1pay", "SeedPay", "pay:admin", "pay/a" }) {
            contextRunner
                    .withPropertyValues(
                            "seed.auth.mode=DEV_MOCK",
                            "seed.auth.app-code=" + badCode)
                    .run(context -> assertThat(context).hasFailed()
                            .getFailure().hasStackTraceContaining("seed.auth.app-code"));
        }
        for (String goodCode : new String[] { "billing", "acme-crm", "order_svc", "seedpay" }) {
            contextRunner
                    .withPropertyValues(
                            "seed.auth.mode=DEV_MOCK",
                            "seed.auth.app-code=" + goodCode)
                    .run(context -> assertThat(context).hasNotFailed());
        }

        // 2b. Missing jwks-uri in GATEWAY mode fails fast (no hardcoded ecosystem default)
        contextRunner
                .withPropertyValues(
                        "seed.auth.mode=GATEWAY",
                        "seed.auth.app-code=billing",
                        "seed.auth.admin-permission.enabled=false")
                .withBean(AdminPermissionProvider.class, () -> (a, s, app) ->
                        new AdminPermissionSnapshot(a, app, true, Set.of(), Set.of("*:*:*"), SeedDataScope.ALL))
                .run(context -> assertThat(context).hasFailed()
                        .getFailure().hasStackTraceContaining("seed.auth.gateway.jwks-uri"));

        // 2c. Missing admin-permission.base-url when enabled=true fails fast (no hardcoded ecosystem default)
        contextRunner
                .withPropertyValues(
                        "seed.auth.mode=GATEWAY",
                        "seed.auth.app-code=billing",
                        "seed.auth.gateway.jwks-uri=http://127.0.0.1:9090/.well-known/jwks.json",
                        "seed.auth.admin-permission.app-key=billing",
                        "seed.auth.admin-permission.secret-key=secret-1234567890")
                .run(context -> assertThat(context).hasFailed()
                        .getFailure().hasStackTraceContaining("seed.auth.admin-permission.base-url"));

        // 3. STANDALONE without StandalonePrincipalResolver blocked
        contextRunner
                .withPropertyValues(
                        "seed.auth.mode=STANDALONE",
                        "seed.auth.app-code=seedadmin",
                        "seed.auth.admin-permission.enabled=false")
                .withBean(AdminPermissionProvider.class, () -> (a, s, app) ->
                        new AdminPermissionSnapshot(a, app, true, Set.of(), Set.of("*:*:*"), SeedDataScope.ALL))
                .run(context -> assertThat(context).hasFailed()
                        .getFailure().hasStackTraceContaining("StandalonePrincipalResolver"));

        // 4. admin-permission.enabled=false without custom AdminPermissionProvider blocked
        contextRunner
                .withPropertyValues(
                        "seed.auth.mode=GATEWAY",
                        "seed.auth.app-code=seedadmin",
                        "seed.auth.gateway.jwks-uri=http://127.0.0.1:9090/.well-known/jwks.json",
                        "seed.auth.admin-permission.enabled=false")
                .run(context -> assertThat(context).hasFailed()
                        .getFailure().hasStackTraceContaining("AdminPermissionProvider"));

        // 5. Unsafe loginUrl (protocol-relative, backslash, javascript:, insecure http:) blocked at startup
        for (String badUrl : new String[] { "//evil.com/login", "/\\evil.com", "javascript:alert(1)", "http://evil.com/login" }) {
            contextRunner
                    .withPropertyValues(
                            "seed.auth.mode=DEV_MOCK",
                            "seed.auth.app-code=seedpay",
                            "seed.auth.c-login-url=" + badUrl)
                    .run(context -> assertThat(context).hasFailed()
                            .getFailure().hasStackTraceContaining("seed.auth.c-login-url"));
        }

        // Valid HTTPS loginUrl is accepted
        contextRunner
                .withPropertyValues(
                        "seed.auth.mode=DEV_MOCK",
                        "seed.auth.app-code=seedpay",
                        "seed.auth.admin-login-url=https://admin.seedfire.cn/admin/login")
                .run(context -> assertThat(context).hasNotFailed());
    }

    @Test
    void trustDomainPathGuardBlocksAllFourViolationCategoriesAtStartup() {
        // 1. Endpoint outside six allowed prefixes
        contextRunner
                .withPropertyValues("seed.auth.mode=DEV_MOCK", "seed.auth.app-code=seedpay")
                .withUserConfiguration(BadPrefixController.class)
                .run(context -> assertThat(context).hasFailed()
                        .getFailure().hasStackTraceContaining("/api/legacy"));

        // 2. /admin/** write endpoint missing @RequiresPermission and @PermitAuthenticatedAdmin
        contextRunner
                .withPropertyValues("seed.auth.mode=DEV_MOCK", "seed.auth.app-code=seedpay")
                .withUserConfiguration(BadAdminWriteNoPermissionController.class)
                .run(context -> assertThat(context).hasFailed()
                        .getFailure().hasStackTraceContaining("must declare @RequiresPermission or @PermitAuthenticatedAdmin"));

        // 3. @RequiresPermission with wrong app prefix
        contextRunner
                .withPropertyValues("seed.auth.mode=DEV_MOCK", "seed.auth.app-code=seedpay")
                .withUserConfiguration(BadPermissionPrefixController.class)
                .run(context -> assertThat(context).hasFailed()
                        .getFailure().hasStackTraceContaining("seedfin:bill:edit"));

        // 4. Cross-domain parameter annotation misuse (@CurrentAdmin on /c/** and @CurrentUser on /admin/**)
        contextRunner
                .withPropertyValues("seed.auth.mode=DEV_MOCK", "seed.auth.app-code=seedpay")
                .withUserConfiguration(BadCrossDomainParamController.class)
                .run(context -> assertThat(context).hasFailed()
                        .getFailure().hasStackTraceContaining("Cross-domain misuse"));

        // 5. Unsupported @CurrentUser / @CurrentAdmin parameter types blocked at startup
        contextRunner
                .withPropertyValues("seed.auth.mode=DEV_MOCK", "seed.auth.app-code=seedpay")
                .withUserConfiguration(BadPrincipalParamTypeController.class)
                .run(context -> assertThat(context).hasFailed()
                        .getFailure()
                        .hasStackTraceContaining("Unsupported @CurrentUser parameter type")
                        .hasStackTraceContaining("Unsupported @CurrentAdmin parameter type"));

        // 6. final / private methods annotated with @RequiresPermission blocked at startup (CGLIB cannot intercept)
        contextRunner
                .withPropertyValues("seed.auth.mode=DEV_MOCK", "seed.auth.app-code=seedpay")
                .withUserConfiguration(BadUnproxyablePermissionMethodController.class)
                .run(context -> assertThat(context).hasFailed()
                        .getFailure().hasStackTraceContaining("cannot be intercepted by Spring AOP"));

        // 7. @RequiresPermission / @PermitAuthenticatedAdmin on non-/admin/** endpoints blocked at startup
        contextRunner
                .withPropertyValues("seed.auth.mode=DEV_MOCK", "seed.auth.app-code=seedpay")
                .withUserConfiguration(BadPermissionOnNonAdminDomainController.class)
                .run(context -> assertThat(context).hasFailed()
                        .getFailure()
                        .hasStackTraceContaining("@RequiresPermission and @PermitAuthenticatedAdmin are only allowed on /admin/** endpoints"));

        // 8. /inner/** signature guard (FAIL mode) catches missing inner filter EVEN WHEN an /open/** filter exists
        var openOnlyFilter = new AbstractOpenApiSignatureFilter<String>() {
            @Override
            protected Optional<VerifiedCredential<String>> resolveCredential(String appKey) {
                return Optional.empty();
            }

            @Override
            protected boolean tryAcquireNonce(String nonceScope, String nonce) {
                return true;
            }

            @Override
            protected void onAuthenticated(HttpServletRequest request, String principal) {
            }
        };
        contextRunner
                .withPropertyValues(
                        "seed.auth.mode=DEV_MOCK",
                        "seed.auth.app-code=seedpay",
                        "seed.auth.path-guard.inner-signature-check=FAIL")
                .withBean("openApiFilterReg", FilterRegistrationBean.class, () -> {
                    var reg = new FilterRegistrationBean<>(openOnlyFilter);
                    reg.addUrlPatterns("/open/*");
                    return reg;
                })
                .withUserConfiguration(InnerOnlyController.class)
                .run(context -> assertThat(context).hasFailed()
                        .getFailure().hasStackTraceContaining("AbstractInnerApiSignatureFilter"));

        // 8b. Registering AbstractInnerApiSignatureFilter satisfies inner-signature-check=FAIL
        var innerFilter = new AbstractInnerApiSignatureFilter() {
            @Override
            protected Optional<VerifiedCredential<String>> resolveCredential(String serviceId) {
                return Optional.empty();
            }

            @Override
            protected boolean tryAcquireNonce(String nonceScope, String nonce) {
                return true;
            }
        };
        contextRunner
                .withPropertyValues(
                        "seed.auth.mode=DEV_MOCK",
                        "seed.auth.app-code=seedpay",
                        "seed.auth.path-guard.inner-signature-check=FAIL")
                .withBean(AbstractInnerApiSignatureFilter.class, () -> innerFilter)
                .withUserConfiguration(InnerOnlyController.class)
                .run(context -> assertThat(context).hasNotFailed());
    }

    @Test
    void argumentResolverFailsClosedOnUnsupportedPrincipalTypesEvenWhenPathGuardDisabled() {
        contextRunner
                .withPropertyValues(
                        "seed.auth.mode=DEV_MOCK",
                        "seed.auth.app-code=seedpay",
                        "seed.auth.path-guard.enabled=false")
                .withUserConfiguration(BadPrincipalParamTypeController.class)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context)
                            .addFilters(context.getBean(TraceIdFilter.class), context.getBean(SeedAuthFilter.class))
                            .build();

                    // Must NOT fall back to query param binding (?userId=victim); fails closed with 500
                    mockMvc.perform(get("/c/bad-param").param("userId", "victim"))
                            .andExpect(status().isInternalServerError());
                    mockMvc.perform(get("/admin/bad-param").param("adminId", "999"))
                            .andExpect(status().isInternalServerError());
                });
    }

    @Test
    void supportsDevMockHardeningStandaloneModeAndInternalActorMdcValidation() {
        // 1. DEV_MOCK default (allow-header-override=false) ignores X-Seed-Mock-* headers
        contextRunner
                .withPropertyValues(
                        "seed.auth.mode=DEV_MOCK",
                        "seed.auth.app-code=seednotify",
                        "seed.auth.dev-mock.admin-id=7",
                        "seed.auth.dev-mock.permissions=seednotify:channel:edit")
                .withUserConfiguration(CompliantController.class)
                .run(context -> {
                    MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context)
                            .addFilters(context.getBean(TraceIdFilter.class), context.getBean(SeedAuthFilter.class))
                            .build();

                    mockMvc.perform(post("/admin/channels/save")
                                    .header(SeedAuthHeaders.MOCK_ADMIN_HEADER, "999")
                                    .header(SeedAuthHeaders.MOCK_PERMISSIONS_HEADER, ""))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.data").value("saved-by-7"));
                });

        // 2. DEV_MOCK with allow-header-override=true allows overriding admin & permissions
        contextRunner
                .withPropertyValues(
                        "seed.auth.mode=DEV_MOCK",
                        "seed.auth.app-code=seednotify",
                        "seed.auth.dev-mock.allow-header-override=true")
                .withUserConfiguration(CompliantController.class)
                .run(context -> {
                    MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context)
                            .addFilters(context.getBean(TraceIdFilter.class), context.getBean(SeedAuthFilter.class))
                            .build();

                    mockMvc.perform(post("/admin/channels/save")
                                    .header(SeedAuthHeaders.MOCK_ADMIN_HEADER, "88")
                                    .header(SeedAuthHeaders.MOCK_PERMISSIONS_HEADER, "seednotify:channel:edit"))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.data").value("saved-by-88"));

                    mockMvc.perform(post("/admin/channels/save")
                                    .header(SeedAuthHeaders.MOCK_ADMIN_HEADER, "88")
                                    .header(SeedAuthHeaders.MOCK_PERMISSIONS_HEADER, "seednotify:channel:view"))
                            .andExpect(status().isForbidden());

                    // MatchMode.ANY allows satisfying either listed permission
                    mockMvc.perform(post("/admin/channels/audit")
                                    .header(SeedAuthHeaders.MOCK_ADMIN_HEADER, "88")
                                    .header(SeedAuthHeaders.MOCK_PERMISSIONS_HEADER, "seednotify:channel:audit"))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.data").value("audited-by-88"));
                });

        // 2b. path-guard.enabled=false disables both startup guard and runtime 404 fallback
        contextRunner
                .withPropertyValues(
                        "seed.auth.mode=DEV_MOCK",
                        "seed.auth.app-code=seedpay",
                        "seed.auth.path-guard.enabled=false")
                .withUserConfiguration(BadPrefixController.class)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context)
                            .addFilters(context.getBean(TraceIdFilter.class), context.getBean(SeedAuthFilter.class))
                            .build();
                    mockMvc.perform(get("/api/legacy"))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.data").value("legacy"));
                });

        // 3. STANDALONE mode end-to-end
        contextRunner
                .withPropertyValues(
                        "seed.auth.mode=STANDALONE",
                        "seed.auth.app-code=seednotify",
                        "seed.auth.admin-permission.enabled=false")
                .withBean(StandalonePrincipalResolver.class, () -> (req, domain) -> {
                    var header = req.getHeader("X-Local-Admin");
                    return header == null ? SeedActor.ANONYMOUS : SeedActor.admin(header);
                })
                .withBean(AdminPermissionProvider.class, () -> (adminId, sessionId, appCode) ->
                        new AdminPermissionSnapshot(
                                adminId, appCode, true, Set.of("admin"), Set.of("*:*:*"), SeedDataScope.ALL))
                .withUserConfiguration(CompliantController.class)
                .run(context -> {
                    MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context)
                            .addFilters(context.getBean(TraceIdFilter.class), context.getBean(SeedAuthFilter.class))
                            .build();

                    mockMvc.perform(post("/admin/channels/save"))
                            .andExpect(status().isUnauthorized());
                    mockMvc.perform(post("/admin/channels/save").header("X-Local-Admin", "42"))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.data").value("saved-by-42"));
                });

        // 4. SeedAuthContext.bindInternalActor validates format strictly
        SeedAuthContext.bindInternalActor("admin:1001");
        assertThat(MDC.get(SeedAuthContext.MDC_INTERNAL_ACTOR)).isEqualTo("admin:1001");
        SeedAuthContext.clear();
        assertThat(MDC.get(SeedAuthContext.MDC_INTERNAL_ACTOR)).isNull();

        SeedAuthContext.bindInternalActor("anonymous:1");
        SeedAuthContext.bindInternalActor("admin:1001\r\nforged");
        SeedAuthContext.bindInternalActor("admin:bad value");
        assertThat(MDC.get(SeedAuthContext.MDC_INTERNAL_ACTOR)).isNull();
    }

    @RestController
    static class CompliantController {

        @PostMapping("/admin/channels/save")
        @RequiresPermission("seednotify:channel:edit")
        public ApiResponse<String> saveChannel(@CurrentAdmin SeedAdminPrincipal admin) {
            return ApiResponse.ok("saved-by-" + admin.adminId());
        }

        @PostMapping("/admin/channels/audit")
        @RequiresPermission(
                value = { "seednotify:channel:edit", "seednotify:channel:audit" },
                mode = RequiresPermission.MatchMode.ANY)
        public ApiResponse<String> auditChannel(@CurrentAdmin SeedAdminPrincipal admin) {
            return ApiResponse.ok("audited-by-" + admin.adminId());
        }
    }

    @RestController
    static class BadPrefixController {

        @GetMapping("/api/legacy")
        ApiResponse<String> legacy() {
            return ApiResponse.ok("legacy");
        }
    }

    @RestController
    static class BadAdminWriteNoPermissionController {

        @PostMapping("/admin/unsafe/write")
        ApiResponse<Void> unsafeWrite(@CurrentAdmin SeedAdminPrincipal admin) {
            return ApiResponse.ok();
        }
    }

    @RestController
    static class BadPermissionPrefixController {

        @PostMapping("/admin/bills/edit")
        @RequiresPermission("seedfin:bill:edit")
        public ApiResponse<Void> wrongPrefix(@CurrentAdmin SeedAdminPrincipal admin) {
            return ApiResponse.ok();
        }
    }

    @RestController
    static class BadCrossDomainParamController {

        @GetMapping("/c/misuse")
        ApiResponse<Void> misuseAdminOnC(@CurrentAdmin SeedAdminPrincipal admin) {
            return ApiResponse.ok();
        }

        @GetMapping("/admin/misuse")
        ApiResponse<Void> misuseUserOnAdmin(@CurrentUser SeedUserPrincipal user) {
            return ApiResponse.ok();
        }
    }

    @RestController
    static class BadPrincipalParamTypeController {

        @GetMapping("/c/bad-param")
        ApiResponse<String> badUserParam(@CurrentUser String userId) {
            return ApiResponse.ok(userId);
        }

        @GetMapping("/admin/bad-param")
        ApiResponse<Long> badAdminParam(@CurrentAdmin Long adminId) {
            return ApiResponse.ok(adminId);
        }
    }

    @RestController
    static class BadUnproxyablePermissionMethodController {

        @PostMapping("/admin/final-op")
        @RequiresPermission("seedpay:order:edit")
        public final ApiResponse<Void> finalMethod(@CurrentAdmin SeedAdminPrincipal admin) {
            return ApiResponse.ok();
        }

        @PostMapping("/admin/private-op")
        @RequiresPermission("seedpay:order:edit")
        private ApiResponse<Void> privateMethod(@CurrentAdmin SeedAdminPrincipal admin) {
            return ApiResponse.ok();
        }
    }

    @RestController
    static class BadPermissionOnNonAdminDomainController {

        @PostMapping("/c/wrong-perm")
        @RequiresPermission("seedpay:order:edit")
        public ApiResponse<Void> permissionOnUserDomain() {
            return ApiResponse.ok();
        }

        @PostMapping("/public/wrong-permit")
        @PermitAuthenticatedAdmin
        public ApiResponse<Void> permitOnPublicDomain() {
            return ApiResponse.ok();
        }
    }

    @RestController
    static class InnerOnlyController {

        @GetMapping("/inner/health-ping")
        ApiResponse<String> innerPing() {
            return ApiResponse.ok("pong");
        }
    }
}
