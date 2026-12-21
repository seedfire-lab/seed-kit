package cn.seedfire.kit.core.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import org.junit.jupiter.api.Test;

import cn.seedfire.kit.core.id.Ulid;

class SignatureValidatorTest {

    @Test
    void validatesSignatureHeadersDefaultsAndCustomValues() {
        assertThat(SeedSignatureHeaders.DEFAULTS.appKeyHeader()).isEqualTo("X-Seed-App-Key");
        assertThat(SeedSignatureHeaders.DEFAULTS.timestampHeader()).isEqualTo("X-Seed-Timestamp");
        assertThat(SeedSignatureHeaders.DEFAULTS.nonceHeader()).isEqualTo("X-Seed-Nonce");
        assertThat(SeedSignatureHeaders.DEFAULTS.signatureHeader()).isEqualTo("X-Seed-Signature");

        SeedSignatureHeaders custom = new SeedSignatureHeaders(" X-App ", " X-Ts ", " X-Nonce ", " X-Sig ");
        assertThat(custom.appKeyHeader()).isEqualTo("X-App");

        assertThatThrownBy(() -> new SeedSignatureHeaders(" ", "X-Ts", "X-Nonce", "X-Sig"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SeedSignatureHeaders("X-App\r\nEvil", "X-Ts", "X-Nonce", "X-Sig"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SeedSignatureHeaders("X App", "X-Ts", "X-Nonce", "X-Sig"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SeedSignatureHeaders("X-App:1", "X-Ts", "X-Nonce", "X-Sig"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void validatesNonceFormatAndBoundaries() {
        assertThat(SignatureValidator.isValidNonce(Ulid.next())).isTrue();
        assertThat(SignatureValidator.isValidNonce("a".repeat(16))).isTrue();
        assertThat(SignatureValidator.isValidNonce("A_b-09".repeat(10) + "1234")).isTrue(); // 64 chars

        assertThat(SignatureValidator.isValidNonce(null)).isFalse();
        assertThat(SignatureValidator.isValidNonce("a".repeat(15))).isFalse();
        assertThat(SignatureValidator.isValidNonce("a".repeat(65))).isFalse();
        assertThat(SignatureValidator.isValidNonce("invalid nonce with space")).isFalse();
        assertThat(SignatureValidator.isValidNonce("invalid$char$123456")).isFalse();
    }

    @Test
    void parsesEpochSecondsAndChecksClockSkewSafely() {
        Clock fixedClock = Clock.fixed(Instant.ofEpochSecond(1_700_000_000L), ZoneOffset.UTC);
        Duration skew = SignatureValidator.DEFAULT_MAX_CLOCK_SKEW;

        assertThat(SignatureValidator.parseEpochSeconds("1700000000")).hasValue(1_700_000_000L);
        assertThat(SignatureValidator.parseEpochSeconds(null)).isEmpty();
        assertThat(SignatureValidator.parseEpochSeconds(" 1700000000 ")).isEmpty();
        assertThat(SignatureValidator.parseEpochSeconds("+1700000000")).isEmpty();
        assertThat(SignatureValidator.parseEpochSeconds("-1700000000")).isEmpty();
        assertThat(SignatureValidator.parseEpochSeconds("999999999999999999999999")).isEmpty();

        assertThat(SignatureValidator.isValidTimestamp("1700000000", fixedClock, skew)).isTrue();
        assertThat(SignatureValidator.isValidTimestamp("1700000300", fixedClock, skew)).isTrue();
        assertThat(SignatureValidator.isValidTimestamp("1699999700", fixedClock, skew)).isTrue();
        assertThat(SignatureValidator.isValidTimestamp("1700000301", fixedClock, skew)).isFalse();
        assertThat(SignatureValidator.isValidTimestamp("1699999699", fixedClock, skew)).isFalse();
        // Milliseconds accidentally passed should be rejected
        assertThat(SignatureValidator.isValidTimestamp("1700000000000", fixedClock, skew)).isFalse();
        // Extreme values must not overflow
        assertThat(SignatureValidator.isValidTimestamp(null, fixedClock, skew)).isFalse();
        assertThat(SignatureValidator.isValidTimestamp("", fixedClock, skew)).isFalse();
        assertThat(SignatureValidator.isTimestampWithinSkew(Long.MAX_VALUE, fixedClock, skew)).isFalse();
        assertThat(SignatureValidator.isTimestampWithinSkew(Long.MIN_VALUE, fixedClock, skew)).isFalse();

        assertThatThrownBy(() -> SignatureValidator.isTimestampWithinSkew(1_700_000_000L, fixedClock, Duration.ofSeconds(-1)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SignatureValidator.isTimestampWithinSkew(1_700_000_000L, fixedClock, Duration.ofMillis(500)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SignatureValidator.isTimestampWithinSkew(1_700_000_000L, fixedClock, Duration.ofSeconds(300, 1)))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
