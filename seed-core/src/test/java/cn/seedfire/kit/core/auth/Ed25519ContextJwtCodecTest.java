package cn.seedfire.kit.core.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Set;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import cn.seedfire.kit.core.auth.SeedContextJwtException.Reason;

class Ed25519ContextJwtCodecTest {

    private static final Instant NOW = Instant.ofEpochSecond(1_798_598_400L);
    private static final Clock FIXED_CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();

    private static KeyPair keyPair1;
    private static KeyPair keyPair2;

    @BeforeAll
    static void initKeys() throws Exception {
        var generator = KeyPairGenerator.getInstance("Ed25519");
        keyPair1 = generator.generateKeyPair();
        keyPair2 = generator.generateKeyPair();
    }

    @Test
    void signsExtractsKidAndVerifiesValidUserAdminAndAnonymousContexts() {
        var adminClaims = new SeedContextClaims(
                Ed25519ContextJwtCodec.EXPECTED_ISSUER,
                "seedmarket",
                "01JGQXB7M2N3P4Q5R6S7T8V9W0",
                SeedPrincipalType.ADMIN,
                "1001",
                "sess_01JGQX9A2B3C4D5E",
                Set.of("seedmarket_admin", "auditor"),
                null,
                NOW,
                NOW.plusSeconds(60));

        var token = Ed25519ContextJwtCodec.sign(adminClaims, "kid-2027-01", keyPair1.getPrivate());
        assertThat(Ed25519ContextJwtCodec.extractKeyId(token)).isEqualTo("kid-2027-01");

        // Round-trip JWK x coordinate encoding/decoding
        var xCoordinate = Ed25519ContextJwtCodec.encodeEd25519PublicKey(keyPair1.getPublic());
        PublicKey reconstructed = Ed25519ContextJwtCodec.decodeEd25519Jwk("OKP", "Ed25519", xCoordinate);
        assertThat(reconstructed.getEncoded()).isEqualTo(keyPair1.getPublic().getEncoded());

        var verified = Ed25519ContextJwtCodec.verify(
                token, reconstructed, "seedmarket", FIXED_CLOCK, Duration.ofSeconds(10));
        assertThat(verified).isEqualTo(adminClaims);

        // Anonymous context round-trip
        var anonClaims = new SeedContextClaims(
                Ed25519ContextJwtCodec.EXPECTED_ISSUER,
                "seedmarket",
                "01JGQXB7M2N3P4Q5R6S7T8V9W1",
                SeedPrincipalType.ANONYMOUS,
                null,
                null,
                Set.of(),
                null,
                NOW,
                NOW.plusSeconds(60));
        var anonToken = Ed25519ContextJwtCodec.sign(anonClaims, "kid-2027-01", keyPair1.getPrivate());
        var verifiedAnon = Ed25519ContextJwtCodec.verify(
                anonToken, keyPair1.getPublic(), "seedmarket", FIXED_CLOCK, Duration.ofSeconds(10));
        assertThat(verifiedAnon.toActor()).isSameAs(SeedActor.ANONYMOUS);
    }

    @Test
    void enforcesClockSkewAudienceIssuerAndWrongKey() {
        var claims = new SeedContextClaims(
                Ed25519ContextJwtCodec.EXPECTED_ISSUER,
                "seedpay",
                "01JGQXB7M2N3P4Q5R6S7T8V9W2",
                SeedPrincipalType.USER,
                "01JGQX8K9V3M4N5P6Q7R8S9T0U",
                "sess_01",
                Set.of(),
                "1001",
                NOW,
                NOW.plusSeconds(60));
        var token = Ed25519ContextJwtCodec.sign(claims, "kid-1", keyPair1.getPrivate());

        // Wrong public key -> INVALID_SIGNATURE
        assertThatThrownBy(() -> Ed25519ContextJwtCodec.verify(
                token, keyPair2.getPublic(), "seedpay", FIXED_CLOCK, Duration.ofSeconds(10)))
                .isInstanceOf(SeedContextJwtException.class)
                .extracting(ex -> ((SeedContextJwtException) ex).reason())
                .isEqualTo(Reason.INVALID_SIGNATURE);

        // Wrong audience -> INVALID_AUDIENCE
        assertThatThrownBy(() -> Ed25519ContextJwtCodec.verify(
                token, keyPair1.getPublic(), "seedfin", FIXED_CLOCK, Duration.ofSeconds(10)))
                .isInstanceOf(SeedContextJwtException.class)
                .extracting(ex -> ((SeedContextJwtException) ex).reason())
                .isEqualTo(Reason.INVALID_AUDIENCE);

        // Within clock skew (exp + 9s) -> still valid
        var withinSkewClock = Clock.fixed(NOW.plusSeconds(69), ZoneOffset.UTC);
        assertThat(Ed25519ContextJwtCodec.verify(
                token, keyPair1.getPublic(), "seedpay", withinSkewClock, Duration.ofSeconds(10)).subject())
                .isEqualTo("01JGQX8K9V3M4N5P6Q7R8S9T0U");

        // At/beyond clock skew (exp + 10s) -> EXPIRED
        var expiredClock = Clock.fixed(NOW.plusSeconds(70), ZoneOffset.UTC);
        assertThatThrownBy(() -> Ed25519ContextJwtCodec.verify(
                token, keyPair1.getPublic(), "seedpay", expiredClock, Duration.ofSeconds(10)))
                .isInstanceOf(SeedContextJwtException.class)
                .extracting(ex -> ((SeedContextJwtException) ex).reason())
                .isEqualTo(Reason.EXPIRED);

        // Wrong issuer -> INVALID_ISSUER
        var wrongIssuerClaims = new SeedContextClaims(
                "evil-gate", "seedpay", "jti-1", SeedPrincipalType.USER, "u1", null, Set.of(), null,
                NOW, NOW.plusSeconds(60));
        var wrongIssuerToken = Ed25519ContextJwtCodec.sign(wrongIssuerClaims, "kid-1", keyPair1.getPrivate());
        assertThatThrownBy(() -> Ed25519ContextJwtCodec.verify(
                wrongIssuerToken, keyPair1.getPublic(), "seedpay", FIXED_CLOCK, Duration.ofSeconds(10)))
                .isInstanceOf(SeedContextJwtException.class)
                .extracting(ex -> ((SeedContextJwtException) ex).reason())
                .isEqualTo(Reason.INVALID_ISSUER);

        // Custom expectedIssuer overload accepts matching non-default gateway issuer
        var customIssuerClaims = new SeedContextClaims(
                "acme-gateway", "billing", "jti-custom", SeedPrincipalType.USER, "u1", "sess_1", Set.of(), null,
                NOW, NOW.plusSeconds(60));
        var customIssuerToken = Ed25519ContextJwtCodec.sign(customIssuerClaims, "kid-1", keyPair1.getPrivate());
        assertThat(Ed25519ContextJwtCodec.verify(
                customIssuerToken, keyPair1.getPublic(), "acme-gateway", "billing", FIXED_CLOCK, Duration.ofSeconds(10)))
                .isEqualTo(customIssuerClaims);

        // Excessive lifetime (> MAX_TOKEN_TTL = 5m) -> INVALID_CLAIMS
        var longLivedClaims = new SeedContextClaims(
                Ed25519ContextJwtCodec.EXPECTED_ISSUER, "seedpay", "jti-long", SeedPrincipalType.USER,
                "u1", "sess_1", Set.of(), null, NOW, NOW.plus(Duration.ofMinutes(10)));
        var longLivedToken = Ed25519ContextJwtCodec.sign(longLivedClaims, "kid-1", keyPair1.getPrivate());
        assertThatThrownBy(() -> Ed25519ContextJwtCodec.verify(
                longLivedToken, keyPair1.getPublic(), "seedpay", FIXED_CLOCK, Duration.ofSeconds(10)))
                .isInstanceOf(SeedContextJwtException.class)
                .extracting(ex -> ((SeedContextJwtException) ex).reason())
                .isEqualTo(Reason.INVALID_CLAIMS);
    }

    @Test
    void rejectsAlgNoneCritHeaderOversizedTokenDuplicateKeysAndInvalidPtype() throws Exception {
        // 1. alg=none
        var algNoneToken = signRaw("{\"alg\":\"none\",\"kid\":\"kid-1\"}", "{\"iss\":\"seed-gate\"}");
        assertThatThrownBy(() -> Ed25519ContextJwtCodec.extractKeyId(algNoneToken))
                .isInstanceOf(SeedContextJwtException.class)
                .extracting(ex -> ((SeedContextJwtException) ex).reason())
                .isEqualTo(Reason.UNSUPPORTED_ALGORITHM);

        // 2. crit header
        var critToken = signRaw("{\"alg\":\"EdDSA\",\"kid\":\"kid-1\",\"crit\":[\"exp\"]}", "{\"iss\":\"seed-gate\"}");
        assertThatThrownBy(() -> Ed25519ContextJwtCodec.extractKeyId(critToken))
                .isInstanceOf(SeedContextJwtException.class)
                .extracting(ex -> ((SeedContextJwtException) ex).reason())
                .isEqualTo(Reason.UNSUPPORTED_CRITICAL_HEADER);

        // 3. Oversized token (> 8192 bytes)
        var hugeToken = "a".repeat(Ed25519ContextJwtCodec.MAX_TOKEN_LENGTH + 1);
        assertThatThrownBy(() -> Ed25519ContextJwtCodec.extractKeyId(hugeToken))
                .isInstanceOf(SeedContextJwtException.class)
                .extracting(ex -> ((SeedContextJwtException) ex).reason())
                .isEqualTo(Reason.TOO_LARGE);

        // 4. Duplicate key in payload (even with valid signature)
        var dupPayload = "{\"iss\":\"seed-gate\",\"aud\":\"seedpay\",\"aud\":\"seedadmin\",\"jti\":\"1\","
                + "\"ptype\":\"USER\",\"sub\":\"u1\",\"iat\":" + NOW.getEpochSecond()
                + ",\"exp\":" + NOW.plusSeconds(60).getEpochSecond() + "}";
        var dupToken = signRaw("{\"alg\":\"EdDSA\",\"kid\":\"kid-1\"}", dupPayload);
        assertThatThrownBy(() -> Ed25519ContextJwtCodec.verify(
                dupToken, keyPair1.getPublic(), "seedpay", FIXED_CLOCK, Duration.ofSeconds(10)))
                .isInstanceOf(SeedContextJwtException.class)
                .extracting(ex -> ((SeedContextJwtException) ex).reason())
                .isEqualTo(Reason.MALFORMED);

        // 5. Invalid ptype (SERVICE not allowed in gateway context)
        var servicePayload = "{\"iss\":\"seed-gate\",\"aud\":\"seedpay\",\"jti\":\"1\",\"ptype\":\"SERVICE\","
                + "\"sub\":\"seedgate\",\"iat\":" + NOW.getEpochSecond()
                + ",\"exp\":" + NOW.plusSeconds(60).getEpochSecond() + "}";
        var serviceToken = signRaw("{\"alg\":\"EdDSA\",\"kid\":\"kid-1\"}", servicePayload);
        assertThatThrownBy(() -> Ed25519ContextJwtCodec.verify(
                serviceToken, keyPair1.getPublic(), "seedpay", FIXED_CLOCK, Duration.ofSeconds(10)))
                .isInstanceOf(SeedContextJwtException.class)
                .extracting(ex -> ((SeedContextJwtException) ex).reason())
                .isEqualTo(Reason.INVALID_CLAIMS);

        // 6. Signature verified BEFORE payload JSON parsing (tampered signature on malformed JSON fails as INVALID_SIGNATURE)
        var badJsonHeader = URL_ENCODER.encodeToString("{\"alg\":\"EdDSA\",\"kid\":\"kid-1\"}".getBytes(StandardCharsets.UTF_8));
        var badJsonPayload = URL_ENCODER.encodeToString("{not-valid-json".getBytes(StandardCharsets.UTF_8));
        var fakeSig = URL_ENCODER.encodeToString(new byte[64]);
        assertThatThrownBy(() -> Ed25519ContextJwtCodec.verify(
                badJsonHeader + "." + badJsonPayload + "." + fakeSig,
                keyPair1.getPublic(), "seedpay", FIXED_CLOCK, Duration.ofSeconds(10)))
                .isInstanceOf(SeedContextJwtException.class)
                .extracting(ex -> ((SeedContextJwtException) ex).reason())
                .isEqualTo(Reason.INVALID_SIGNATURE);

        // 7. Invalid JWK key length / kty / crv
        assertThatThrownBy(() -> Ed25519ContextJwtCodec.decodeEd25519PublicKey(URL_ENCODER.encodeToString(new byte[31])))
                .isInstanceOf(SeedContextJwtException.class)
                .extracting(ex -> ((SeedContextJwtException) ex).reason())
                .isEqualTo(Reason.INVALID_KEY);
        assertThatThrownBy(() -> Ed25519ContextJwtCodec.decodeEd25519Jwk("RSA", "Ed25519", URL_ENCODER.encodeToString(new byte[32])))
                .isInstanceOf(SeedContextJwtException.class)
                .extracting(ex -> ((SeedContextJwtException) ex).reason())
                .isEqualTo(Reason.INVALID_KEY);
    }

    private static String signRaw(String headerJson, String payloadJson) throws Exception {
        var encodedHeader = URL_ENCODER.encodeToString(headerJson.getBytes(StandardCharsets.UTF_8));
        var encodedPayload = URL_ENCODER.encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
        var signingInput = encodedHeader + "." + encodedPayload;
        var sig = Signature.getInstance("Ed25519");
        sig.initSign(keyPair1.getPrivate());
        sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + URL_ENCODER.encodeToString(sig.sign());
    }
}
