package cn.seedfire.kit.auth;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.mock.http.client.MockClientHttpResponse;
import org.springframework.web.client.RestClient;

import cn.seedfire.kit.auth.internal.JwksKeyCache;
import cn.seedfire.kit.core.auth.Ed25519ContextJwtCodec;

class JwksKeyCacheTest {

    private static KeyPair keyPair1;
    private static KeyPair keyPair2;

    @BeforeAll
    static void initKeys() throws Exception {
        var generator = KeyPairGenerator.getInstance("Ed25519");
        keyPair1 = generator.generateKeyPair();
        keyPair2 = generator.generateKeyPair();
    }

    @Test
    void supportsKeyRotationNegativeCachingAndStaleKeyPreservationOnFailure() {
        var jwksBody = new AtomicReference<>(jwksJson("kid-1", keyPair1));
        var failJwks = new AtomicBoolean(false);
        var fetchCount = new AtomicInteger(0);

        RestClient stubClient = RestClient.builder()
                .requestFactory((uri, method) -> new MockClientHttpRequest(method, uri) {
                    @Override
                    protected ClientHttpResponse executeInternal() {
                        fetchCount.incrementAndGet();
                        if (failJwks.get()) {
                            return new MockClientHttpResponse(new byte[0], HttpStatus.SERVICE_UNAVAILABLE);
                        }
                        var response = new MockClientHttpResponse(
                                jwksBody.get().getBytes(StandardCharsets.UTF_8), HttpStatus.OK);
                        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
                        return response;
                    }
                })
                .build();

        var clock = new MutableClock(Instant.ofEpochSecond(1_800_000_000L));
        var cache = new JwksKeyCache(
                "http://seedgate-engine:9090/.well-known/jwks.json",
                Duration.ofMinutes(10),
                Duration.ofSeconds(30),
                stubClient,
                null,
                clock);

        // 1. Initial fetch loads kid-1 and caches it
        var first = cache.resolveKey("kid-1");
        assertThat(first.status()).isEqualTo(JwksKeyCache.Status.FOUND);
        assertThat(first.publicKey().getEncoded()).isEqualTo(keyPair1.getPublic().getEncoded());
        assertThat(cache.resolveKey("kid-1").status()).isEqualTo(JwksKeyCache.Status.FOUND);
        assertThat(fetchCount.get()).isEqualTo(1);

        // 2. Key rotation: server publishes kid-2; requesting kid-2 triggers immediate refresh (zero 401 jitter)
        jwksBody.set(jwksJsonTwoKeys("kid-1", keyPair1, "kid-2", keyPair2));
        var rotated = cache.resolveKey("kid-2");
        assertThat(rotated.status()).isEqualTo(JwksKeyCache.Status.FOUND);
        assertThat(rotated.publicKey().getEncoded()).isEqualTo(keyPair2.getPublic().getEncoded());
        assertThat(fetchCount.get()).isEqualTo(2);

        // 3. Unknown invalid kid triggers 1 refresh then gets negatively cached for 30s
        assertThat(cache.resolveKey("kid-evil").status()).isEqualTo(JwksKeyCache.Status.UNKNOWN_KID);
        assertThat(fetchCount.get()).isEqualTo(3);
        assertThat(cache.resolveKey("kid-evil").status()).isEqualTo(JwksKeyCache.Status.UNKNOWN_KID);
        assertThat(fetchCount.get()).isEqualTo(3);

        // After 31s negative cache expires, another lookup re-checks JWKS
        clock.advance(Duration.ofSeconds(31));
        assertThat(cache.resolveKey("kid-evil").status()).isEqualTo(JwksKeyCache.Status.UNKNOWN_KID);
        assertThat(fetchCount.get()).isEqualTo(4);

        // 4. After TTL expires and JWKS server goes down, previously cached keys are preserved with backoff
        clock.advance(Duration.ofMinutes(11));
        failJwks.set(true);
        int fetchesBeforeFailure = fetchCount.get();
        var preserved = cache.resolveKey("kid-1");
        assertThat(preserved.status()).isEqualTo(JwksKeyCache.Status.FOUND);
        assertThat(preserved.publicKey().getEncoded()).isEqualTo(keyPair1.getPublic().getEncoded());
        assertThat(fetchCount.get()).isEqualTo(fetchesBeforeFailure + 1);

        // Subsequent calls for cached kid within backoff window do NOT hammer the down JWKS endpoint
        assertThat(cache.resolveKey("kid-1").status()).isEqualTo(JwksKeyCache.Status.FOUND);
        assertThat(cache.resolveKey("kid-1").status()).isEqualTo(JwksKeyCache.Status.FOUND);
        assertThat(fetchCount.get()).isEqualTo(fetchesBeforeFailure + 1);

        // Requesting an uncached kid while JWKS is down returns UNAVAILABLE WITHOUT triggering extra HTTP calls
        assertThat(cache.resolveKey("kid-3").status()).isEqualTo(JwksKeyCache.Status.UNAVAILABLE);
        assertThat(cache.resolveKey("kid-unknown-4").status()).isEqualTo(JwksKeyCache.Status.UNAVAILABLE);
        assertThat(fetchCount.get()).isEqualTo(fetchesBeforeFailure + 1);

        // After backoff expires and JWKS recovers, cache refreshes cleanly again
        clock.advance(Duration.ofSeconds(31));
        failJwks.set(false);
        int fetchesBeforeRecovery = fetchCount.get();
        assertThat(cache.resolveKey("kid-1").status()).isEqualTo(JwksKeyCache.Status.FOUND);
        assertThat(fetchCount.get()).isEqualTo(fetchesBeforeRecovery + 1);
    }

    @Test
    void enforcesGlobalFailureBackoffOnColdStartWhenSnapshotIsNull() {
        var failJwks = new AtomicBoolean(true);
        var fetchCount = new AtomicInteger(0);

        RestClient stubClient = RestClient.builder()
                .requestFactory((uri, method) -> new MockClientHttpRequest(method, uri) {
                    @Override
                    protected ClientHttpResponse executeInternal() {
                        fetchCount.incrementAndGet();
                        if (failJwks.get()) {
                            return new MockClientHttpResponse(new byte[0], HttpStatus.SERVICE_UNAVAILABLE);
                        }
                        var response = new MockClientHttpResponse(
                                jwksJson("kid-1", keyPair1).getBytes(StandardCharsets.UTF_8), HttpStatus.OK);
                        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
                        return response;
                    }
                })
                .build();

        var clock = new MutableClock(Instant.ofEpochSecond(1_800_000_000L));
        var cache = new JwksKeyCache(
                "http://seedgate-engine:9090/.well-known/jwks.json",
                Duration.ofMinutes(10),
                Duration.ofSeconds(30),
                stubClient,
                null,
                clock);

        // First cold-start failure triggers 1 HTTP call and opens 30s global failure backoff
        assertThat(cache.resolveKey("kid-1").status()).isEqualTo(JwksKeyCache.Status.UNAVAILABLE);
        assertThat(fetchCount.get()).isEqualTo(1);

        // Subsequent lookups (same or unknown kid) within backoff immediately return UNAVAILABLE with 0 extra fetches
        assertThat(cache.resolveKey("kid-1").status()).isEqualTo(JwksKeyCache.Status.UNAVAILABLE);
        assertThat(cache.resolveKey("kid-random").status()).isEqualTo(JwksKeyCache.Status.UNAVAILABLE);
        assertThat(fetchCount.get()).isEqualTo(1);

        // After 31s backoff expires and JWKS recovers, next call succeeds
        clock.advance(Duration.ofSeconds(31));
        failJwks.set(false);
        assertThat(cache.resolveKey("kid-1").status()).isEqualTo(JwksKeyCache.Status.FOUND);
        assertThat(fetchCount.get()).isEqualTo(2);
    }

    @Test
    void boundsNegativeKidCacheAndSkipsNonEdDsaAlgEntries() {
        var x1 = Ed25519ContextJwtCodec.encodeEd25519PublicKey(keyPair1.getPublic());
        var x2 = Ed25519ContextJwtCodec.encodeEd25519PublicKey(keyPair2.getPublic());
        var jwksPayload = "{\"keys\":["
                + "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"use\":\"sig\",\"alg\":\"EdDSA\",\"kid\":\"kid-1\",\"x\":\"" + x1 + "\"},"
                + "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"use\":\"sig\",\"alg\":\"RS256\",\"kid\":\"kid-bad-alg\",\"x\":\"" + x2 + "\"}"
                + "]}";
        var fetchCount = new AtomicInteger(0);

        RestClient stubClient = RestClient.builder()
                .requestFactory((uri, method) -> new MockClientHttpRequest(method, uri) {
                    @Override
                    protected ClientHttpResponse executeInternal() {
                        fetchCount.incrementAndGet();
                        var response = new MockClientHttpResponse(
                                jwksPayload.getBytes(StandardCharsets.UTF_8), HttpStatus.OK);
                        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
                        return response;
                    }
                })
                .build();

        var clock = new MutableClock(Instant.ofEpochSecond(1_800_000_000L));
        var cache = new JwksKeyCache(
                "http://seedgate-engine:9090/.well-known/jwks.json",
                Duration.ofMinutes(10),
                Duration.ofSeconds(30),
                2,
                stubClient,
                null,
                clock);

        // Non-EdDSA alg JWK is ignored; valid EdDSA JWK is loaded
        assertThat(cache.resolveKey("kid-1").status()).isEqualTo(JwksKeyCache.Status.FOUND);
        assertThat(cache.resolveKey("kid-bad-alg").status()).isEqualTo(JwksKeyCache.Status.UNKNOWN_KID);
        assertThat(fetchCount.get()).isEqualTo(2);

        // Fill negative cache beyond max size = 2: kid-bad-alg evicted after adding kid-evil-1 & kid-evil-2
        clock.advance(Duration.ofSeconds(1));
        assertThat(cache.resolveKey("kid-evil-1").status()).isEqualTo(JwksKeyCache.Status.UNKNOWN_KID);
        clock.advance(Duration.ofSeconds(1));
        assertThat(cache.resolveKey("kid-evil-2").status()).isEqualTo(JwksKeyCache.Status.UNKNOWN_KID);
        assertThat(fetchCount.get()).isEqualTo(4);

        // kid-evil-1 and kid-evil-2 remain negatively cached (zero extra fetches)
        assertThat(cache.resolveKey("kid-evil-1").status()).isEqualTo(JwksKeyCache.Status.UNKNOWN_KID);
        assertThat(cache.resolveKey("kid-evil-2").status()).isEqualTo(JwksKeyCache.Status.UNKNOWN_KID);
        assertThat(fetchCount.get()).isEqualTo(4);

        // Earliest entry (kid-bad-alg) was evicted, so looking it up triggers a refresh
        assertThat(cache.resolveKey("kid-bad-alg").status()).isEqualTo(JwksKeyCache.Status.UNKNOWN_KID);
        assertThat(fetchCount.get()).isEqualTo(5);
    }

    private static String jwksJson(String kid, KeyPair pair) {
        var x = Ed25519ContextJwtCodec.encodeEd25519PublicKey(pair.getPublic());
        return "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"use\":\"sig\",\"kid\":\"" + kid
                + "\",\"x\":\"" + x + "\"}]}";
    }

    private static String jwksJsonTwoKeys(String kid1, KeyPair pair1, String kid2, KeyPair pair2) {
        var x1 = Ed25519ContextJwtCodec.encodeEd25519PublicKey(pair1.getPublic());
        var x2 = Ed25519ContextJwtCodec.encodeEd25519PublicKey(pair2.getPublic());
        return "{\"keys\":["
                + "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"use\":\"sig\",\"kid\":\"" + kid1 + "\",\"x\":\"" + x1 + "\"},"
                + "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"use\":\"sig\",\"kid\":\"" + kid2 + "\",\"x\":\"" + x2 + "\"}"
                + "]}";
    }

    private static final class MutableClock extends Clock {

        private Instant current;

        MutableClock(Instant initial) {
            this.current = initial;
        }

        void advance(Duration duration) {
            this.current = this.current.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return this.current;
        }
    }
}
