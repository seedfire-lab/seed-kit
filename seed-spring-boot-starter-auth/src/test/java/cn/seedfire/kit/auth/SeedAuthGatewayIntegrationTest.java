package cn.seedfire.kit.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.head;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.mock.http.client.MockClientHttpResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;

import cn.seedfire.kit.auth.internal.JwksKeyCache;
import cn.seedfire.kit.auth.internal.SeedAuthFilter;
import cn.seedfire.kit.core.api.ApiResponse;
import cn.seedfire.kit.core.api.CommonErrorCodes;
import cn.seedfire.kit.core.auth.Ed25519ContextJwtCodec;
import cn.seedfire.kit.core.auth.SeedActor;
import cn.seedfire.kit.core.auth.SeedContextClaims;
import cn.seedfire.kit.core.auth.SeedDataScope;
import cn.seedfire.kit.core.auth.SeedPrincipalType;
import cn.seedfire.kit.core.crypto.CanonicalRequestSigner;
import cn.seedfire.kit.core.crypto.SeedSignatureHeaders;
import cn.seedfire.kit.core.security.SecretValue;
import cn.seedfire.kit.core.trace.TraceIds;
import cn.seedfire.kit.web.exception.SeedWebExceptionAutoConfiguration;
import cn.seedfire.kit.web.response.SeedWebResponseAutoConfiguration;
import cn.seedfire.kit.web.trace.SeedWebTraceAutoConfiguration;
import cn.seedfire.kit.web.trace.TraceIdFilter;
import jakarta.servlet.http.HttpServletRequest;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

class SeedAuthGatewayIntegrationTest {

    private static final Instant NOW = Instant.ofEpochSecond(1_800_000_000L);
    private static final Clock FIXED_CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private static KeyPair keyPair;
    private AtomicBoolean failJwks;
    private AtomicReference<AdminPermissionSnapshot> stubSnapshot;
    private AtomicBoolean failPermissionProvider;

    private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(
                    JacksonAutoConfiguration.class,
                    WebMvcAutoConfiguration.class,
                    SeedWebTraceAutoConfiguration.class,
                    SeedWebResponseAutoConfiguration.class,
                    SeedWebExceptionAutoConfiguration.class,
                    SeedAuthAutoConfiguration.class));

    @BeforeAll
    static void initKeys() throws Exception {
        keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    @BeforeEach
    void setUp() {
        this.failJwks = new AtomicBoolean(false);
        this.failPermissionProvider = new AtomicBoolean(false);
        this.stubSnapshot = new AtomicReference<>(new AdminPermissionSnapshot(
                "1001", "seedpay", true,
                Set.of("seedpay_admin"),
                Set.of("seedpay:order:list", "seedpay:order:edit"),
                SeedDataScope.ALL));
    }

    @AfterEach
    void tearDown() {
        SeedAuthContext.clear();
        MDC.clear();
    }

    @Test
    void enforcesGatewayTrustDomainsPathSecurityErrorEnvelopeAndCleanup() {
        contextRunner
                .withPropertyValues(
                        "seed.auth.mode=GATEWAY",
                        "seed.auth.app-code=seedpay",
                        "seed.auth.c-login-url=/hub/login",
                        "seed.auth.gateway.jwks-uri=http://127.0.0.1:9090/.well-known/jwks.json",
                        "seed.auth.admin-permission.enabled=false")
                .withBean(Clock.class, () -> FIXED_CLOCK)
                .withBean(JwksKeyCache.class, this::buildStubJwksCache)
                .withBean(AdminPermissionProvider.class, () -> (adminId, sessionId, appCode) -> {
                    if (this.failPermissionProvider.get()) {
                        throw new RuntimeException("simulated upstream outage");
                    }
                    // Verify execution ordering: SeedAuthContext already carries admin:<id> before provider runs
                    assertThat(SeedAuthContext.currentInternalActor("seedpay")).isEqualTo("admin:" + adminId);
                    return this.stubSnapshot.get();
                })
                .withUserConfiguration(TestControllersConfig.class)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    var traceFilter = context.getBean(TraceIdFilter.class);
                    var authFilter = context.getBean(SeedAuthFilter.class);
                    // Verify deterministic filter order: TraceIdFilter (+10) < SeedAuthFilter (+15) < Inner/Open (+20)
                    assertThat(traceFilter.getOrder()).isLessThan(authFilter.getOrder());
                    assertThat(authFilter.getOrder()).isLessThan(AbstractInnerApiSignatureFilter.DEFAULT_FILTER_ORDER);

                    MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context)
                            .addFilters(traceFilter, authFilter)
                            .build();

                    var userToken = signToken(SeedPrincipalType.USER, "01JUSER01", "sess_u1", "seedpay", NOW.plusSeconds(60));
                    var adminToken = signToken(SeedPrincipalType.ADMIN, "1001", "sess_a1", "seedpay", NOW.plusSeconds(60));
                    var openAppToken = signToken(SeedPrincipalType.OPEN_APP, "ak_001", null, "seedpay", NOW.plusSeconds(60));
                    var wrongAudToken = signToken(SeedPrincipalType.USER, "01JUSER01", "sess_u1", "seedfin", NOW.plusSeconds(60));
                    var expiredToken = signToken(SeedPrincipalType.USER, "01JUSER01", "sess_u1", "seedpay", NOW.minusSeconds(30));

                    // 1. /public/** anonymous injects null & Optional.empty(), and omits internal actor
                    mockMvc.perform(get("/public/info").header(TraceIds.HEADER_TRACE_ID, "t-pub-anon"))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.data.userId").value("anonymous"))
                            .andExpect(jsonPath("$.data.optPresent").value(false))
                            .andExpect(jsonPath("$.data.internalActor").value("NULL"))
                            .andExpect(jsonPath("$.traceId").value("t-pub-anon"));

                    // 2. /public/** with valid USER token injects principal
                    mockMvc.perform(get("/public/info").header(SeedAuthHeaders.CONTEXT_HEADER, userToken))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.data.userId").value("01JUSER01"))
                            .andExpect(jsonPath("$.data.optPresent").value(true));

                    // 2b. /public/** with expired USER token degrades to anonymous + X-Seed-Auth-Hint: expired
                    mockMvc.perform(get("/public/info").header(SeedAuthHeaders.CONTEXT_HEADER, expiredToken))
                            .andExpect(status().isOk())
                            .andExpect(header().string(SeedAuthHeaders.AUTH_HINT_HEADER, SeedAuthHeaders.AUTH_HINT_EXPIRED))
                            .andExpect(jsonPath("$.data.userId").value("anonymous"))
                            .andExpect(jsonPath("$.data.optPresent").value(false));

                    // 2c. /public/** with wrong audience STILL fails closed with 401 (never degrades tampered/wrong-aud)
                    mockMvc.perform(get("/public/info").header(SeedAuthHeaders.CONTEXT_HEADER, wrongAudToken))
                            .andExpect(status().isUnauthorized())
                            .andExpect(header().doesNotExist(SeedAuthHeaders.AUTH_HINT_HEADER));

                    // 3. /public/** rejects ADMIN & OPEN_APP tokens with 401
                    mockMvc.perform(get("/public/info").header(SeedAuthHeaders.CONTEXT_HEADER, adminToken))
                            .andExpect(status().isUnauthorized())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.UNAUTHORIZED));
                    mockMvc.perform(get("/public/info").header(SeedAuthHeaders.CONTEXT_HEADER, openAppToken))
                            .andExpect(status().isUnauthorized())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.UNAUTHORIZED));

                    // 4. /c/** requires USER token; missing/expired/wrong-aud/ADMIN -> 401 with USER loginUrl
                    mockMvc.perform(get("/c/orders").header(TraceIds.HEADER_TRACE_ID, "t-c-401"))
                            .andExpect(status().isUnauthorized())
                            .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.UNAUTHORIZED))
                            .andExpect(jsonPath("$.data.authDomain").value("USER"))
                            .andExpect(jsonPath("$.data.loginUrl").value("/hub/login"))
                            .andExpect(jsonPath("$.traceId").value("t-c-401"));

                    mockMvc.perform(get("/c/orders").header(SeedAuthHeaders.CONTEXT_HEADER, wrongAudToken))
                            .andExpect(status().isUnauthorized());
                    mockMvc.perform(get("/c/orders").header(SeedAuthHeaders.CONTEXT_HEADER, expiredToken))
                            .andExpect(status().isUnauthorized());
                    mockMvc.perform(get("/c/orders").header(SeedAuthHeaders.CONTEXT_HEADER, adminToken))
                            .andExpect(status().isUnauthorized());
                    mockMvc.perform(get("/c/orders").header(SeedAuthHeaders.CONTEXT_HEADER, userToken))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.data").value("01JUSER01"));

                    // 5. /admin/** succeeds with ADMIN token + matching @RequiresPermission (class + method AND)
                    mockMvc.perform(post("/admin/orders/edit").header(SeedAuthHeaders.CONTEXT_HEADER, adminToken))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.data").value("edited-by-1001"));

                    // Missing method permission -> 403 FORBIDDEN (AOP -> SeedApiExceptionHandler -> SeedApiErrorRenderer)
                    mockMvc.perform(post("/admin/orders/delete")
                                    .header(TraceIds.HEADER_TRACE_ID, "t-aop-403")
                                    .header(SeedAuthHeaders.CONTEXT_HEADER, adminToken))
                            .andExpect(status().isForbidden())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.FORBIDDEN))
                            .andExpect(jsonPath("$.traceId").value("t-aop-403"));

                    // @PermitAuthenticatedAdmin endpoint succeeds without fine-grained permission
                    mockMvc.perform(post("/admin/logout").header(SeedAuthHeaders.CONTEXT_HEADER, adminToken))
                            .andExpect(status().isOk());

                    // 6. appAuthorized=false with matching echo -> 403 APP_FORBIDDEN
                    this.stubSnapshot.set(new AdminPermissionSnapshot(
                            "1001", "seedpay", false, Set.of(), Set.of(), SeedDataScope.SELF));
                    mockMvc.perform(post("/admin/logout")
                                    .header(TraceIds.HEADER_TRACE_ID, "t-app-403")
                                    .header(SeedAuthHeaders.CONTEXT_HEADER, adminToken))
                            .andExpect(status().isForbidden())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.APP_FORBIDDEN))
                            .andExpect(jsonPath("$.traceId").value("t-app-403"));

                    // 7. Provider exception -> 503 AUTH_UNAVAILABLE with data=null and traceId
                    this.failPermissionProvider.set(true);
                    MvcResult err503 = mockMvc.perform(post("/admin/logout")
                                    .header(TraceIds.HEADER_TRACE_ID, "t-perm-503")
                                    .header(SeedAuthHeaders.CONTEXT_HEADER, adminToken))
                            .andExpect(status().isServiceUnavailable())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.AUTH_UNAVAILABLE))
                            .andExpect(jsonPath("$.data").doesNotExist())
                            .andExpect(jsonPath("$.traceId").value("t-perm-503"))
                            .andReturn();
                    JsonNode errNode = JSON.readTree(err503.getResponse().getContentAsString(StandardCharsets.UTF_8));
                    assertThat(errNode.propertyNames())
                            .containsExactlyInAnyOrder("code", "message", "data", "traceId", "timestamp");

                    // 8. Path bypass attempts -> 400 VALIDATION_ERROR; unknown prefix -> 404 NOT_FOUND; HEAD writes no body
                    mockMvc.perform(get("/admin/../public/info"))
                            .andExpect(status().isBadRequest())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.VALIDATION_ERROR));
                    mockMvc.perform(get(URI.create("http://localhost/admin/.%2e/public/info")))
                            .andExpect(status().isBadRequest())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.VALIDATION_ERROR));
                    mockMvc.perform(get(URI.create("http://localhost/admin/%2e./public/info")))
                            .andExpect(status().isBadRequest())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.VALIDATION_ERROR));
                    mockMvc.perform(get(URI.create("http://localhost/admin/%2e/orders")))
                            .andExpect(status().isBadRequest())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.VALIDATION_ERROR));
                    mockMvc.perform(get(URI.create("http://localhost/admin%2fsecret")))
                            .andExpect(status().isBadRequest())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.VALIDATION_ERROR));
                    mockMvc.perform(get("/admin;x=1/orders"))
                            .andExpect(status().isBadRequest())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.VALIDATION_ERROR));
                    mockMvc.perform(get("/unknown/path").header(TraceIds.HEADER_TRACE_ID, "t-404"))
                            .andExpect(status().isNotFound())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.NOT_FOUND))
                            .andExpect(jsonPath("$.traceId").value("t-404"));
                    MvcResult headRes = mockMvc.perform(head("/unknown/path"))
                            .andExpect(status().isNotFound())
                            .andReturn();
                    assertThat(headRes.getResponse().getContentAsByteArray()).isEmpty();

                    // 9. /inner/** does NOT pollute MDC with unverified X-Seed-Internal-Actor
                    mockMvc.perform(get("/inner/ping")
                                    .header(SeedAuthHeaders.INTERNAL_ACTOR_HEADER, "admin:forged"))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.data.mdcActor").value("NULL"))
                            .andExpect(jsonPath("$.data.fallbackActor").value("system:seedpay"));

                    // 10. Verify ThreadLocal & MDC are strictly cleared after every request
                    assertThat(SeedAuthContext.currentActor()).isSameAs(SeedActor.ANONYMOUS);
                    assertThat(SeedAuthContext.currentAdmin()).isEmpty();
                    assertThat(MDC.get(SeedAuthContext.MDC_INTERNAL_ACTOR)).isNull();
                });
    }

    @Test
    void whenJwksUnreachablePublicDegradesToAnonymousWhileProtectedDomainsReturn503() {
        this.failJwks.set(true);
        contextRunner
                .withPropertyValues(
                        "seed.auth.mode=GATEWAY",
                        "seed.auth.app-code=seedpay",
                        "seed.auth.gateway.jwks-uri=http://127.0.0.1:9090/.well-known/jwks.json",
                        "seed.auth.admin-permission.enabled=false")
                .withBean(Clock.class, () -> FIXED_CLOCK)
                .withBean(JwksKeyCache.class, this::buildStubJwksCache)
                .withBean(AdminPermissionProvider.class, () -> (a, s, app) -> this.stubSnapshot.get())
                .withUserConfiguration(TestControllersConfig.class)
                .run(context -> {
                    MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context)
                            .addFilters(context.getBean(TraceIdFilter.class), context.getBean(SeedAuthFilter.class))
                            .build();

                    var userToken = signToken(SeedPrincipalType.USER, "01JUSER01", "sess_u1", "seedpay", NOW.plusSeconds(60));
                    var adminToken = signToken(SeedPrincipalType.ADMIN, "1001", "sess_a1", "seedpay", NOW.plusSeconds(60));

                    // /public/** degrades to anonymous instead of failing 503
                    mockMvc.perform(get("/public/info").header(SeedAuthHeaders.CONTEXT_HEADER, userToken))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.data.userId").value("anonymous"));

                    // /c/** and /admin/** fail-closed with 503 AUTH_UNAVAILABLE
                    mockMvc.perform(get("/c/orders").header(SeedAuthHeaders.CONTEXT_HEADER, userToken))
                            .andExpect(status().isServiceUnavailable())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.AUTH_UNAVAILABLE));

                    mockMvc.perform(post("/admin/logout").header(SeedAuthHeaders.CONTEXT_HEADER, adminToken))
                            .andExpect(status().isServiceUnavailable())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.AUTH_UNAVAILABLE));
                });
    }

    @Test
    void supportsNeutralDefaultLoginUrlCustomAppCodeAndCustomExpectedIssuer() {
        contextRunner
                .withPropertyValues(
                        "seed.auth.mode=GATEWAY",
                        "seed.auth.app-code=acme-billing",
                        "seed.auth.gateway.jwks-uri=http://127.0.0.1:9090/.well-known/jwks.json",
                        "seed.auth.gateway.expected-issuer=acme-gateway",
                        "seed.auth.admin-permission.enabled=false")
                .withBean(Clock.class, () -> FIXED_CLOCK)
                .withBean(JwksKeyCache.class, this::buildStubJwksCache)
                .withBean(AdminPermissionProvider.class, () -> (a, s, app) -> this.stubSnapshot.get())
                .withUserConfiguration(PublicAndUserController.class)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context)
                            .addFilters(context.getBean(TraceIdFilter.class), context.getBean(SeedAuthFilter.class))
                            .build();

                    // Neutral default c-login-url is /login
                    mockMvc.perform(get("/c/orders"))
                            .andExpect(status().isUnauthorized())
                            .andExpect(jsonPath("$.data.loginUrl").value("/login"));

                    // Token issued by custom expected-issuer succeeds
                    var customToken = signTokenWithIssuer(
                            "acme-gateway", SeedPrincipalType.USER, "u_acme_1", "sess_1", "acme-billing", NOW.plusSeconds(60));
                    mockMvc.perform(get("/c/orders").header(SeedAuthHeaders.CONTEXT_HEADER, customToken))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.data").value("u_acme_1"));

                    // Default seed-gate issuer is rejected when expected-issuer is acme-gateway
                    var defaultIssuerToken = signTokenWithIssuer(
                            Ed25519ContextJwtCodec.EXPECTED_ISSUER, SeedPrincipalType.USER, "u_acme_1", "sess_1",
                            "acme-billing", NOW.plusSeconds(60));
                    mockMvc.perform(get("/c/orders").header(SeedAuthHeaders.CONTEXT_HEADER, defaultIssuerToken))
                            .andExpect(status().isUnauthorized());
                });
    }

    @Test
    void abstractInnerApiSignatureFilterVerifiesSignatureBindsActorAndClearsMdc() {
        var innerSecret = SecretValue.of("inner_secret_seedgate_test_123456");
        var innerFilter = new AbstractInnerApiSignatureFilter(
                Duration.ofSeconds(300), 1024 * 1024, null, JSON, FIXED_CLOCK) {
            @Override
            protected Optional<VerifiedCredential<String>> resolveCredential(String serviceId) {
                if ("seedgate".equals(serviceId)) {
                    return Optional.of(new VerifiedCredential<>(innerSecret, serviceId, serviceId));
                }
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
                        "seed.auth.app-code=seedpay")
                .withBean(AbstractInnerApiSignatureFilter.class, () -> innerFilter)
                .withUserConfiguration(TestControllersConfig.class)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    var authFilter = context.getBean(SeedAuthFilter.class);
                    assertThat(innerFilter.getOrder()).isEqualTo(AbstractInnerApiSignatureFilter.DEFAULT_FILTER_ORDER);
                    assertThat(authFilter.getOrder()).isLessThan(innerFilter.getOrder());

                    MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context)
                            .addFilters(context.getBean(TraceIdFilter.class), authFilter, innerFilter)
                            .build();

                    // Non-/inner path is bypassed cleanly by AbstractInnerApiSignatureFilter (shouldNotFilter)
                    mockMvc.perform(get("/public/info"))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.data.userId").value("anonymous"));

                    // Missing inner signature -> 401
                    mockMvc.perform(get("/inner/ping"))
                            .andExpect(status().isUnauthorized())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.UNAUTHORIZED));

                    // Valid inner signature + X-Seed-Internal-Actor -> 200, binds SERVICE actor, MDC & caller attribute
                    var ts = Long.toString(NOW.getEpochSecond());
                    var nonce = "01JNONCEINNER0000000000001";
                    var canonical = CanonicalRequestSigner.INSTANCE.canonicalRequest(
                            "GET", "/inner/ping", null, ts, nonce, CanonicalRequestSigner.EMPTY_BODY_SHA256);
                    var signature = CanonicalRequestSigner.INSTANCE.sign(innerSecret, canonical);

                    mockMvc.perform(get("/inner/ping")
                                    .header(SeedSignatureHeaders.DEFAULT_SERVICE_ID_HEADER, "seedgate")
                                    .header(SeedSignatureHeaders.DEFAULT_TIMESTAMP_HEADER, ts)
                                    .header(SeedSignatureHeaders.DEFAULT_NONCE_HEADER, nonce)
                                    .header(SeedSignatureHeaders.DEFAULT_SIGNATURE_HEADER, signature)
                                    .header(SeedAuthHeaders.INTERNAL_ACTOR_HEADER, "admin:1001"))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.data.mdcActor").value("admin:1001"))
                            .andExpect(jsonPath("$.data.callerService").value("seedgate"))
                            .andExpect(jsonPath("$.data.actorType").value("SERVICE"))
                            .andExpect(jsonPath("$.data.actorSubject").value("seedgate"));

                    assertThat(SeedAuthContext.currentActor()).isSameAs(SeedActor.ANONYMOUS);
                    assertThat(MDC.get(SeedAuthContext.MDC_INTERNAL_ACTOR)).isNull();
                });
    }

    private JwksKeyCache buildStubJwksCache() {
        var x = Ed25519ContextJwtCodec.encodeEd25519PublicKey(keyPair.getPublic());
        var jwksJson = "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"use\":\"sig\",\"kid\":\"kid-1\",\"x\":\""
                + x + "\"}]}";
        RestClient stubClient = RestClient.builder()
                .requestFactory((uri, method) -> new MockClientHttpRequest(method, uri) {
                    @Override
                    protected ClientHttpResponse executeInternal() {
                        if (failJwks.get()) {
                            return new MockClientHttpResponse(new byte[0], HttpStatus.SERVICE_UNAVAILABLE);
                        }
                        var response = new MockClientHttpResponse(
                                jwksJson.getBytes(StandardCharsets.UTF_8), HttpStatus.OK);
                        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
                        return response;
                    }
                })
                .build();
        return new JwksKeyCache(
                "http://seedgate-engine:9090/.well-known/jwks.json",
                Duration.ofMinutes(10),
                Duration.ofSeconds(30),
                stubClient,
                JSON,
                FIXED_CLOCK);
    }

    private static String signToken(SeedPrincipalType ptype, String sub, String sid, String aud, Instant exp) {
        return signTokenWithIssuer(Ed25519ContextJwtCodec.EXPECTED_ISSUER, ptype, sub, sid, aud, exp);
    }

    private static String signTokenWithIssuer(String issuer,
                                              SeedPrincipalType ptype,
                                              String sub,
                                              String sid,
                                              String aud,
                                              Instant exp) {
        var claims = new SeedContextClaims(
                issuer,
                aud,
                "01JTI001",
                ptype,
                sub,
                sid,
                Set.of(),
                null,
                NOW.minusSeconds(60),
                exp);
        return Ed25519ContextJwtCodec.sign(claims, "kid-1", keyPair.getPrivate());
    }

    @Configuration(proxyBeanMethods = false)
    static class TestControllersConfig {

        @Bean
        PublicAndUserController publicAndUserController() {
            return new PublicAndUserController();
        }

        @Bean
        AdminOrdersController adminOrdersController() {
            return new AdminOrdersController();
        }

        @Bean
        AdminAccountController adminAccountController() {
            return new AdminAccountController();
        }

        @Bean
        InnerPingController innerPingController() {
            return new InnerPingController();
        }
    }

    @RestController
    static class PublicAndUserController {

        @GetMapping("/public/info")
        ApiResponse<Map<String, Object>> publicInfo(
                @CurrentUser(required = false) SeedUserPrincipal user,
                @CurrentUser(required = false) Optional<SeedUserPrincipal> optUser) {
            var internalActor = SeedAuthContext.currentInternalActor("seedpay");
            return ApiResponse.ok(Map.of(
                    "userId", user == null ? "anonymous" : user.userId(),
                    "optPresent", optUser.isPresent(),
                    "internalActor", internalActor == null ? "NULL" : internalActor));
        }

        @GetMapping("/c/orders")
        ApiResponse<String> listOrders(@CurrentUser SeedUserPrincipal user) {
            return ApiResponse.ok(user.userId());
        }
    }

    @RestController
    @RequiresPermission("seedpay:order:list")
    static class AdminOrdersController {

        @PostMapping("/admin/orders/edit")
        @RequiresPermission("seedpay:order:edit")
        public ApiResponse<String> edit(@CurrentAdmin SeedAdminPrincipal admin) {
            return ApiResponse.ok("edited-by-" + admin.adminId());
        }

        @PostMapping("/admin/orders/delete")
        @RequiresPermission("seedpay:order:delete")
        public ApiResponse<String> delete(@CurrentAdmin SeedAdminPrincipal admin) {
            return ApiResponse.ok("deleted");
        }
    }

    @RestController
    static class AdminAccountController {

        @PostMapping("/admin/logout")
        @PermitAuthenticatedAdmin
        public ApiResponse<Void> logout(@CurrentAdmin SeedAdminPrincipal admin) {
            return ApiResponse.ok();
        }
    }

    @RestController
    static class InnerPingController {

        @GetMapping("/inner/ping")
        ApiResponse<Map<String, String>> ping(HttpServletRequest request) {
            var mdcActor = MDC.get(SeedAuthContext.MDC_INTERNAL_ACTOR);
            var fallbackActor = SeedAuthContext.currentInternalActor("seedpay");
            var callerService = request.getAttribute(AbstractInnerApiSignatureFilter.ATTR_CALLER_SERVICE_ID);
            var currentActor = SeedAuthContext.currentActor();
            return ApiResponse.ok(Map.of(
                    "mdcActor", mdcActor == null ? "NULL" : mdcActor,
                    "fallbackActor", fallbackActor == null ? "NULL" : fallbackActor,
                    "callerService", callerService == null ? "NULL" : callerService.toString(),
                    "actorType", currentActor.type().name(),
                    "actorSubject", currentActor.subjectId() == null ? "NULL" : currentActor.subjectId()));
        }
    }
}
