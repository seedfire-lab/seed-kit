package cn.seedfire.kit.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.mock.http.client.MockClientHttpResponse;

import cn.seedfire.kit.auth.internal.SeedAdminPermissionClient;
import cn.seedfire.kit.core.api.CommonErrorCodes;
import cn.seedfire.kit.core.auth.SeedActor;
import cn.seedfire.kit.core.auth.SeedDataScope;
import cn.seedfire.kit.core.crypto.CanonicalRequestSigner;
import cn.seedfire.kit.core.crypto.SeedSignatureHeaders;
import cn.seedfire.kit.core.security.SecretValue;
import cn.seedfire.kit.core.trace.TraceIds;

class SeedAdminPermissionClientTest {

    private static final SecretValue SECRET = SecretValue.of("inner_secret_seedpay_2027_abcdef");
    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.ofEpochSecond(1_800_000_000L), ZoneOffset.UTC);

    private AtomicInteger statusCode;
    private AtomicReference<String> responseBody;
    private AtomicInteger delayMs;
    private AtomicBoolean simulateTimeout;
    private AtomicInteger requestCount;
    private AtomicReference<String> lastServiceId;
    private AtomicReference<String> lastTraceId;
    private AtomicReference<String> lastInternalActor;
    private AtomicReference<Boolean> lastSignatureValid;
    private ClientHttpRequestFactory stubRequestFactory;

    @BeforeEach
    void setUp() {
        this.statusCode = new AtomicInteger(200);
        this.responseBody = new AtomicReference<>(validPermissionEnvelope("1001", "seedpay", true));
        this.delayMs = new AtomicInteger(0);
        this.simulateTimeout = new AtomicBoolean(false);
        this.requestCount = new AtomicInteger(0);
        this.lastServiceId = new AtomicReference<>();
        this.lastTraceId = new AtomicReference<>();
        this.lastInternalActor = new AtomicReference<>();
        this.lastSignatureValid = new AtomicReference<>(false);

        this.stubRequestFactory = (uri, method) -> new MockClientHttpRequest(method, uri) {
            @Override
            protected ClientHttpResponse executeInternal() throws IOException {
                requestCount.incrementAndGet();
                var headers = getHeaders();
                lastServiceId.set(headers.getFirst(SeedSignatureHeaders.DEFAULT_SERVICE_ID_HEADER));
                lastTraceId.set(headers.getFirst(TraceIds.HEADER_TRACE_ID));
                lastInternalActor.set(headers.getFirst(SeedSignatureHeaders.INTERNAL_ACTOR_HEADER));

                var ts = headers.getFirst(SeedSignatureHeaders.DEFAULT_TIMESTAMP_HEADER);
                var nonce = headers.getFirst(SeedSignatureHeaders.DEFAULT_NONCE_HEADER);
                var sig = headers.getFirst(SeedSignatureHeaders.DEFAULT_SIGNATURE_HEADER);
                var canonical = CanonicalRequestSigner.INSTANCE.canonicalRequest(
                        method.name(),
                        uri.getRawPath(),
                        uri.getRawQuery(),
                        ts,
                        nonce,
                        CanonicalRequestSigner.EMPTY_BODY_SHA256);
                lastSignatureValid.set(CanonicalRequestSigner.INSTANCE.verify(SECRET, canonical, sig));

                int sleepMillis = delayMs.get();
                if (sleepMillis > 0) {
                    try {
                        Thread.sleep(sleepMillis);
                    } catch (InterruptedException ignored) {
                        Thread.currentThread().interrupt();
                    }
                }
                if (simulateTimeout.get()) {
                    throw new SocketTimeoutException("Simulated read timeout");
                }

                var response = new MockClientHttpResponse(
                        responseBody.get().getBytes(StandardCharsets.UTF_8),
                        HttpStatus.valueOf(statusCode.get()));
                response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
                return response;
            }
        };
    }

    @AfterEach
    void tearDown() {
        SeedAuthContext.clear();
        MDC.clear();
    }

    @Test
    void signsOutboundRequestWithInnerHeadersPropagatesTraceAndActorAndCachesSnapshot() {
        var client = buildClient(Duration.ofSeconds(60), 100);
        MDC.put(TraceIds.MDC_TRACE_ID, "trace-perm-001");
        SeedAuthContext.bindActor(SeedActor.admin("1001"));

        var snapshot = client.load("1001", "sess_01J", "seedpay");
        assertThat(snapshot.adminId()).isEqualTo("1001");
        assertThat(snapshot.appCode()).isEqualTo("seedpay");
        assertThat(snapshot.appAuthorized()).isTrue();
        assertThat(snapshot.roles()).containsExactly("seedpay_admin");
        assertThat(snapshot.permissions()).containsExactly("seedpay:order:list");
        assertThat(snapshot.dataScope()).isEqualTo(
                new SeedDataScope(SeedDataScope.ScopeType.CUSTOM_DEPTS, Set.of(10L, 20L)));

        assertThat(this.lastServiceId.get()).isEqualTo("seedpay");
        assertThat(this.lastTraceId.get()).isEqualTo("trace-perm-001");
        assertThat(this.lastInternalActor.get()).isEqualTo("admin:1001");
        assertThat(this.lastSignatureValid.get()).isTrue();
        assertThat(this.requestCount.get()).isEqualTo(1);

        // Second call hits local cache
        assertThat(client.load("1001", "sess_01J", "seedpay")).isEqualTo(snapshot);
        assertThat(this.requestCount.get()).isEqualTo(1);
    }

    @Test
    void rejectsNonNumericAdminIdAndMapsAllUpstreamErrorsTo503WithoutNegativeCaching() {
        var client = buildClient(Duration.ofSeconds(60), 100);

        // 1. Path injection / illegal adminId rejected before HTTP call -> 401 UNAUTHORIZED
        for (String badAdminId : List.of("../admin", "admin/1", "admin 1", "admin?x=1")) {
            assertThatThrownBy(() -> client.load(badAdminId, "sess_1", "seedpay"))
                    .isInstanceOf(SeedAuthException.class)
                    .satisfies(ex -> {
                        var authEx = (SeedAuthException) ex;
                        assertThat(authEx.httpStatus()).isEqualTo(401);
                        assertThat(authEx.errorCode()).isEqualTo(CommonErrorCodes.UNAUTHORIZED);
                    });
        }
        assertThat(this.requestCount.get()).isZero();

        // 1b. Non-numeric safe adminId (ULID / UUID / alphanumeric with _ or -) is accepted
        this.responseBody.set(validPermissionEnvelope("01JADMIN_01-A", "seedpay", true));
        assertThat(client.load("01JADMIN_01-A", "sess_ulid", "seedpay").adminId()).isEqualTo("01JADMIN_01-A");
        assertThat(this.requestCount.get()).isEqualTo(1);
        this.responseBody.set(validPermissionEnvelope("1001", "seedpay", true));

        // 2. HTTP 401 / 403 / 500 from SeedAdmin -> all 503 AUTH_UNAVAILABLE (never 403 APP_FORBIDDEN)
        for (int errStatus : List.of(401, 403, 500)) {
            this.statusCode.set(errStatus);
            assertThatThrownBy(() -> client.load("1001", "sess_err", "seedpay"))
                    .isInstanceOf(SeedAuthException.class)
                    .satisfies(ex -> {
                        var authEx = (SeedAuthException) ex;
                        assertThat(authEx.httpStatus()).isEqualTo(503);
                        assertThat(authEx.errorCode()).isEqualTo(CommonErrorCodes.AUTH_UNAVAILABLE);
                    });
        }

        // 3. Echo mismatch (wrong adminId or appCode) -> 503 AUTH_UNAVAILABLE
        this.statusCode.set(200);
        this.responseBody.set(validPermissionEnvelope("9999", "seedpay", true));
        assertThatThrownBy(() -> client.load("1001", "sess_err", "seedpay"))
                .isInstanceOf(SeedAuthException.class)
                .extracting(ex -> ((SeedAuthException) ex).httpStatus())
                .isEqualTo(503);

        this.responseBody.set(validPermissionEnvelope("1001", "seedfin", true));
        assertThatThrownBy(() -> client.load("1001", "sess_err", "seedpay"))
                .isInstanceOf(SeedAuthException.class)
                .extracting(ex -> ((SeedAuthException) ex).httpStatus())
                .isEqualTo(503);

        // 4. Read timeout -> 503 AUTH_UNAVAILABLE
        this.responseBody.set(validPermissionEnvelope("1001", "seedpay", true));
        this.simulateTimeout.set(true);
        assertThatThrownBy(() -> client.load("1001", "sess_err", "seedpay"))
                .isInstanceOf(SeedAuthException.class)
                .extracting(ex -> ((SeedAuthException) ex).httpStatus())
                .isEqualTo(503);

        // 5. Oversized response body (> 256 KB) -> 503 AUTH_UNAVAILABLE
        this.simulateTimeout.set(false);
        this.responseBody.set("{\"code\":\"OK\",\"data\":\"" + "x".repeat(300_000) + "\"}");
        assertThatThrownBy(() -> client.load("1001", "sess_err", "seedpay"))
                .isInstanceOf(SeedAuthException.class)
                .extracting(ex -> ((SeedAuthException) ex).httpStatus())
                .isEqualTo(503);

        // 6. Recovery immediately succeeds (proves 5xx/timeout/oversized errors were NOT negative-cached)
        this.responseBody.set(validPermissionEnvelope("1001", "seedpay", true));
        assertThat(client.load("1001", "sess_err", "seedpay").appAuthorized()).isTrue();
    }

    @Test
    void mergesConcurrentRequestsViaSingleFlightAndEnforcesBoundedCacheSize() throws Exception {
        var client = buildClient(Duration.ofSeconds(60), 2);
        this.delayMs.set(100);

        int threads = 8;
        var pool = Executors.newFixedThreadPool(threads);
        var startGate = new CountDownLatch(1);
        try {
            List<Future<AdminPermissionSnapshot>> futures = new ArrayList<>();
            for (int i = 0; i < threads; i++) {
                futures.add(pool.submit(() -> {
                    startGate.await();
                    return client.load("1001", "sess_concurrent", "seedpay");
                }));
            }
            startGate.countDown();
            for (Future<AdminPermissionSnapshot> future : futures) {
                assertThat(future.get().appAuthorized()).isTrue();
            }
            // All 8 concurrent threads merged into a single HTTP request
            assertThat(this.requestCount.get()).isEqualTo(1);
        } finally {
            pool.shutdownNow();
        }

        // Bounded cache max-size = 2 evicts oldest when 3rd distinct session is loaded
        this.delayMs.set(0);
        client.load("1001", "sess_2", "seedpay");
        client.load("1001", "sess_3", "seedpay");
        assertThat(this.requestCount.get()).isEqualTo(3);
    }

    private SeedAdminPermissionClient buildClient(Duration cacheTtl, int maxSize) {
        return new SeedAdminPermissionClient(
                "http://seedadmin-backend:8190",
                "seedpay",
                "seedpay",
                SECRET,
                "/admin/login",
                cacheTtl,
                maxSize,
                this.stubRequestFactory,
                null,
                FIXED_CLOCK);
    }

    private static String validPermissionEnvelope(String adminId, String appCode, boolean authorized) {
        return """
                {
                  "code": "OK",
                  "message": "OK",
                  "data": {
                    "adminId": "%s",
                    "appCode": "%s",
                    "appAuthorized": %s,
                    "roles": ["seedpay_admin"],
                    "permissions": ["seedpay:order:list"],
                    "dataScope": {
                      "scopeType": "CUSTOM_DEPTS",
                      "deptIds": [10, 20]
                    }
                  },
                  "traceId": "trace-admin",
                  "timestamp": "2027-01-01T00:00:00Z"
                }
                """.formatted(adminId, appCode, authorized);
    }
}
