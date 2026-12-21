package cn.seedfire.kit.core.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Base64;

import org.junit.jupiter.api.Test;

class PasswordHasherTest {

    @Test
    void hashesWithRandomSaltAndMatchesCorrectly() {
        PasswordHasher hasher = new PasswordHasher(10_000);
        String h1 = hasher.hash("S3edF!re#2026");
        String h2 = hasher.hash("S3edF!re#2026");

        assertThat(h1).startsWith("pbkdf2$10000$");
        assertThat(h1).isNotEqualTo(h2);
        assertThat(hasher.matches("S3edF!re#2026", h1)).isTrue();
        assertThat(hasher.matches("S3edF!re#2026", h2)).isTrue();
        assertThat(hasher.matches("wrong-password", h1)).isFalse();
        assertThat(hasher.matches(null, h1)).isFalse();
        assertThat(hasher.matches("", h1)).isFalse();
        assertThat(hasher.matches("S3edF!re#2026", null)).isFalse();
        assertThat(hasher.matches("S3edF!re#2026", "   ")).isFalse();
    }

    @Test
    void rejectsTamperedIterationsSaltAndHashLengths() {
        PasswordHasher hasher = new PasswordHasher(10_000);
        String validSalt = Base64.getEncoder().encodeToString(new byte[16]);
        String validHash = Base64.getEncoder().encodeToString(new byte[32]);

        // Iterations out of bounds
        assertThat(hasher.matches("pwd", "pbkdf2$9999$" + validSalt + "$" + validHash)).isFalse();
        assertThat(hasher.matches("pwd", "pbkdf2$1000001$" + validSalt + "$" + validHash)).isFalse();
        assertThat(hasher.matches("pwd", "pbkdf2$notanumber$" + validSalt + "$" + validHash)).isFalse();

        // Salt too short (< 8B) or too long (> 64B); hash too short (< 16B) or too long (> 64B)
        String shortSalt = Base64.getEncoder().encodeToString(new byte[4]);
        String hugeSalt = Base64.getEncoder().encodeToString(new byte[65]);
        String shortHash = Base64.getEncoder().encodeToString(new byte[8]);
        String hugeHash = Base64.getEncoder().encodeToString(new byte[65]);
        assertThat(hasher.matches("pwd", "pbkdf2$10000$" + shortSalt + "$" + validHash)).isFalse();
        assertThat(hasher.matches("pwd", "pbkdf2$10000$" + hugeSalt + "$" + validHash)).isFalse();
        assertThat(hasher.matches("pwd", "pbkdf2$10000$" + validSalt + "$" + shortHash)).isFalse();
        assertThat(hasher.matches("pwd", "pbkdf2$10000$" + validSalt + "$" + hugeHash)).isFalse();

        // Malformed prefix / segments / base64
        assertThat(hasher.matches("pwd", "bcrypt$10000$" + validSalt + "$" + validHash)).isFalse();
        assertThat(hasher.matches("pwd", "pbkdf2$10000$" + validSalt)).isFalse();
        assertThat(hasher.matches("pwd", "pbkdf2$10000$***invalid***$" + validHash)).isFalse();
    }

    @Test
    void detectsWhenRehashIsNeededAndValidatesConstructor() {
        PasswordHasher legacyHasher = new PasswordHasher(10_000);
        PasswordHasher strongHasher = new PasswordHasher(20_000);

        String legacyEncoded = legacyHasher.hash("secret123");
        assertThat(strongHasher.matches("secret123", legacyEncoded)).isTrue();
        assertThat(strongHasher.needsRehash(legacyEncoded)).isTrue();
        assertThat(legacyHasher.needsRehash(legacyEncoded)).isFalse();
        assertThat(strongHasher.needsRehash("invalid-format")).isFalse();

        assertThat(new PasswordHasher(PasswordHasher.MIN_ITERATIONS).iterations())
                .isEqualTo(PasswordHasher.MIN_ITERATIONS);
        assertThat(new PasswordHasher(PasswordHasher.MAX_ITERATIONS).iterations())
                .isEqualTo(PasswordHasher.MAX_ITERATIONS);
        assertThatThrownBy(() -> new PasswordHasher(9_999)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new PasswordHasher(1_000_001)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> legacyHasher.hash("")).isInstanceOf(IllegalArgumentException.class);
    }
}
