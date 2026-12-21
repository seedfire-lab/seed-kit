package cn.seedfire.kit.web.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Set;

import org.junit.jupiter.api.Test;

import cn.seedfire.kit.core.api.SeedApiException;
import cn.seedfire.kit.core.auth.AuthPrincipal;
import cn.seedfire.kit.core.auth.AuthSources;
import cn.seedfire.kit.core.security.SecretValue;

class Hs256JwtCodecTest {

    private static final String STRONG_SECRET = "seedkit-hs256-super-strong-secret-key-2026!!";

    @Test
    void issuesAndVerifiesWithSecondPrecisionEqualityAndRedactedToString() {
        // Non-zero nanos in clock must be truncated to epoch seconds so issue/verify principals strictly equal
        Clock fixedClock = Clock.fixed(Instant.ofEpochSecond(1_700_000_000L, 987_654_321L), ZoneOffset.UTC);
        byte[] rawSecret = STRONG_SECRET.getBytes(StandardCharsets.UTF_8);
        Hs256JwtCodec codec = new Hs256JwtCodec(rawSecret, "seednotify", null, fixedClock);

        // Mutating caller's byte array after construction must not affect codec
        rawSecret[0] = 0;

        AuthPrincipal input = AuthPrincipal.of("1001", "alice", "ADMIN", AuthSources.LOCAL);
        Hs256JwtCodec.IssuedToken issued = codec.issue(input, Duration.ofMinutes(30));

        assertThat(issued.ttlSeconds()).isEqualTo(1800L);
        assertThat(issued.principal().tokenId()).isNotBlank();
        assertThat(issued.principal().issuedAt()).isEqualTo(Instant.ofEpochSecond(1_700_000_000L));
        assertThat(issued.principal().expireAt()).isEqualTo(Instant.ofEpochSecond(1_700_001_800L));
        assertThat(issued.toString()).contains("[REDACTED]").doesNotContain(issued.token());

        AuthPrincipal verified = codec.verify(issued.token());
        assertThat(verified).isEqualTo(issued.principal());
    }

    @Test
    void rejectsTamperingAlgNoneWrongIssuerExpirationAndRevocation() {
        Clock t0 = Clock.fixed(Instant.ofEpochSecond(1_700_000_000L), ZoneOffset.UTC);
        Hs256JwtCodec notifyCodec = new Hs256JwtCodec(SecretValue.of(STRONG_SECRET), "seednotify", null, t0);
        Hs256JwtCodec payCodec = new Hs256JwtCodec(SecretValue.of(STRONG_SECRET), "seedpay", null, t0);

        Hs256JwtCodec.IssuedToken issued = notifyCodec.issue(
                AuthPrincipal.of("1001", "alice", "ADMIN", AuthSources.LOCAL),
                Duration.ofSeconds(60));

        // 1. Cross-service issuer mismatch rejected even when sharing secret
        assertThatThrownBy(() -> payCodec.verify(issued.token()))
                .isInstanceOf(SeedApiException.class)
                .extracting(ex -> ((SeedApiException) ex).httpStatus())
                .isEqualTo(401);

        // 2. Tampered signature rejected
        String[] parts = issued.token().split("\\.");
        String tamperedSig = parts[0] + "." + parts[1] + "." + (parts[2].startsWith("a") ? "b" : "a") + parts[2].substring(1);
        assertThatThrownBy(() -> notifyCodec.verify(tamperedSig))
                .isInstanceOf(SeedApiException.class)
                .extracting(ex -> ((SeedApiException) ex).httpStatus())
                .isEqualTo(401);

        // 3. alg=none downgrade attack rejected
        String noneHeader = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String algNoneToken = noneHeader + "." + parts[1] + "." + parts[2];
        assertThatThrownBy(() -> notifyCodec.verify(algNoneToken))
                .isInstanceOf(SeedApiException.class)
                .extracting(ex -> ((SeedApiException) ex).httpStatus())
                .isEqualTo(401);

        // 4. Malformed / padding / blank tokens rejected as 401 (never 500)
        assertThatThrownBy(() -> notifyCodec.verify(null)).isInstanceOf(SeedApiException.class);
        assertThatThrownBy(() -> notifyCodec.verify("not.a.valid.jwt")).isInstanceOf(SeedApiException.class);
        assertThatThrownBy(() -> notifyCodec.verify(parts[0] + "." + parts[1] + "=" + "." + parts[2]))
                .isInstanceOf(SeedApiException.class);

        // 5. Revoked jti rejected
        Set<String> revoked = Set.of(issued.principal().tokenId());
        assertThatThrownBy(() -> notifyCodec.verify(issued.token(), revoked::contains))
                .isInstanceOf(SeedApiException.class)
                .satisfies(ex -> {
                    SeedApiException apiEx = (SeedApiException) ex;
                    assertThat(apiEx.httpStatus()).isEqualTo(401);
                    assertThat(apiEx.errorCode()).isEqualTo("TOKEN_REVOKED");
                });

        // 6. Expired token rejected (at exact exp == now) AND must NOT invoke revokedChecker
        Clock tExpired = Clock.fixed(Instant.ofEpochSecond(1_700_000_060L), ZoneOffset.UTC);
        Hs256JwtCodec expiredClockCodec = new Hs256JwtCodec(SecretValue.of(STRONG_SECRET), "seednotify", null, tExpired);
        boolean[] checkerInvoked = { false };
        assertThatThrownBy(() -> expiredClockCodec.verify(issued.token(), jti -> {
            checkerInvoked[0] = true;
            return false;
        }))
                .isInstanceOf(SeedApiException.class)
                .satisfies(ex -> {
                    SeedApiException apiEx = (SeedApiException) ex;
                    assertThat(apiEx.httpStatus()).isEqualTo(401);
                    assertThat(apiEx.errorCode()).isEqualTo("TOKEN_EXPIRED");
                });
        assertThat(checkerInvoked[0]).isFalse();

        // 7. Oversized token (> MAX_TOKEN_LENGTH) rejected as 401 before Base64/JSON parsing
        assertThatThrownBy(() -> notifyCodec.verify("a".repeat(Hs256JwtCodec.MAX_TOKEN_LENGTH + 1)))
                .isInstanceOf(SeedApiException.class)
                .extracting(ex -> ((SeedApiException) ex).httpStatus())
                .isEqualTo(401);
    }

    @Test
    void rejectsExtremeTimestampsMissingOrWrongTypeClaimsAndMissingIssuerAs401() throws Exception {
        Clock t0 = Clock.fixed(Instant.ofEpochSecond(1_700_000_000L), ZoneOffset.UTC);
        Hs256JwtCodec codecWithIss = new Hs256JwtCodec(SecretValue.of(STRONG_SECRET), "seednotify", null, t0);
        Hs256JwtCodec codecNoIss = new Hs256JwtCodec(SecretValue.of(STRONG_SECRET), null, null, t0);

        // Token signed without iss must be rejected by codec requiring expectedIssuer
        String noIssToken = codecNoIss.issue(
                AuthPrincipal.of("1", "alice", "ADMIN", AuthSources.LOCAL), Duration.ofMinutes(5)).token();
        assertThatThrownBy(() -> codecWithIss.verify(noIssToken))
                .isInstanceOf(SeedApiException.class)
                .extracting(ex -> ((SeedApiException) ex).httpStatus())
                .isEqualTo(401);

        // Hand-signed tokens with extreme exp/iat (Long.MAX_VALUE -> DateTimeException) or bad claims must map to 401
        String extremeExp = signRawPayload("{\"sub\":\"1\",\"uname\":\"a\",\"role\":\"ADMIN\",\"jti\":\"j1\",\"iat\":1700000000,\"exp\":9223372036854775807}");
        String extremeIat = signRawPayload("{\"sub\":\"1\",\"uname\":\"a\",\"role\":\"ADMIN\",\"jti\":\"j1\",\"iat\":9223372036854775807,\"exp\":1700003600}");
        String nonIntegralExp = signRawPayload("{\"sub\":\"1\",\"uname\":\"a\",\"role\":\"ADMIN\",\"jti\":\"j1\",\"exp\":\"1700003600\"}");
        String missingSub = signRawPayload("{\"uname\":\"a\",\"role\":\"ADMIN\",\"jti\":\"j1\",\"exp\":1700003600}");
        String nonStringRole = signRawPayload("{\"sub\":\"1\",\"uname\":\"a\",\"role\":123,\"jti\":\"j1\",\"exp\":1700003600}");
        String blankJti = signRawPayload("{\"sub\":\"1\",\"uname\":\"a\",\"role\":\"ADMIN\",\"jti\":\"  \",\"exp\":1700003600}");

        for (String bad : new String[] { extremeExp, extremeIat, nonIntegralExp, missingSub, nonStringRole, blankJti }) {
            assertThatThrownBy(() -> codecNoIss.verify(bad))
                    .isInstanceOf(SeedApiException.class)
                    .extracting(ex -> ((SeedApiException) ex).httpStatus())
                    .isEqualTo(401);
        }
    }

    @Test
    void evaluatesSlidingRenewalAndValidatesWeakSecretOrInvalidTtl() {
        Clock t0 = Clock.fixed(Instant.ofEpochSecond(1_700_000_000L), ZoneOffset.UTC);
        Hs256JwtCodec codec0 = new Hs256JwtCodec(SecretValue.of(STRONG_SECRET), null, null, t0);
        Duration ttl = Duration.ofSeconds(100);
        AuthPrincipal principal = codec0.issue(
                AuthPrincipal.of("u1", "bob", "VIEWER", AuthSources.DEMO), ttl).principal();

        // At t+50 (remaining 50) -> false; at t+51 (remaining 49 < 50) -> true; at t+100 -> false
        assertThat(new Hs256JwtCodec(SecretValue.of(STRONG_SECRET), null, null,
                Clock.fixed(Instant.ofEpochSecond(1_700_000_050L), ZoneOffset.UTC)).shouldRenew(principal, ttl)).isFalse();
        assertThat(new Hs256JwtCodec(SecretValue.of(STRONG_SECRET), null, null,
                Clock.fixed(Instant.ofEpochSecond(1_700_000_051L), ZoneOffset.UTC)).shouldRenew(principal, ttl)).isTrue();
        assertThat(new Hs256JwtCodec(SecretValue.of(STRONG_SECRET), null, null,
                Clock.fixed(Instant.ofEpochSecond(1_700_000_100L), ZoneOffset.UTC)).shouldRenew(principal, ttl)).isFalse();

        // Weak/empty/null secret & short/huge TTL rejected cleanly as IllegalArgumentException
        assertThatThrownBy(() -> new Hs256JwtCodec("too-short".getBytes(StandardCharsets.UTF_8)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Hs256JwtCodec((SecretValue) null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Hs256JwtCodec(SecretValue.of("")))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Hs256JwtCodec(SecretValue.of("too-short")))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> codec0.issue(principal, Duration.ofMillis(500)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> codec0.issue(principal, Duration.ofSeconds(Long.MAX_VALUE)))
                .isInstanceOf(IllegalArgumentException.class);
        AuthPrincipal oversizedPrincipal = AuthPrincipal.of("1", "u".repeat(7000), "ADMIN", AuthSources.LOCAL);
        assertThatThrownBy(() -> codec0.issue(oversizedPrincipal, Duration.ofMinutes(5)))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private static String signRawPayload(String payloadJson) throws Exception {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        String header = encoder.encodeToString("{\"alg\":\"HS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String payload = encoder.encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
        String input = header + "." + payload;
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new javax.crypto.spec.SecretKeySpec(STRONG_SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        String sig = encoder.encodeToString(mac.doFinal(input.getBytes(StandardCharsets.US_ASCII)));
        return input + "." + sig;
    }
}
