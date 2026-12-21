package cn.seedfire.kit.core.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class SecretGeneratorTest {

    @Test
    void generatesUrlSafeAndHexSecretsWithPrefixes() {
        String s1 = SecretGenerator.randomUrlSafe(24);
        String s2 = SecretGenerator.randomUrlSafe(24);
        assertThat(s1).matches("^[A-Za-z0-9_-]{32}$");
        assertThat(s1).isNotEqualTo(s2);

        String prefixed = SecretGenerator.randomUrlSafe("ak_sn_", 16);
        assertThat(prefixed).startsWith("ak_sn_");
        assertThat(prefixed.substring("ak_sn_".length())).matches("^[A-Za-z0-9_-]{22}$");

        String hex = SecretGenerator.randomHex(16);
        assertThat(hex).matches("^[0-9a-f]{32}$");
        assertThat(SecretGenerator.randomHex("sk_", 8)).matches("^sk_[0-9a-f]{16}$");
    }

    @Test
    void generatesReadableCodesWithoutConfusingCharacters() {
        for (int i = 0; i < 50; i++) {
            String code = SecretGenerator.randomReadableCode("SF", 3, 4);
            assertThat(code).matches("^SF-[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$");
            String body = code.substring(3);
            assertThat(body).doesNotContain("0", "O", "1", "I");
        }

        assertThat(SecretGenerator.randomReadableCode("SF-", 2, 4))
                .matches("^SF-[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$");
        assertThat(SecretGenerator.randomReadableCode(null, 2, 5))
                .matches("^[2-9A-HJ-NP-Z]{5}-[2-9A-HJ-NP-Z]{5}$");
    }

    @Test
    void rejectsInvalidLengths() {
        assertThatThrownBy(() -> SecretGenerator.randomUrlSafe(0)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SecretGenerator.randomHex(-1)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SecretGenerator.randomReadableCode("SF", 0, 4))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SecretGenerator.randomReadableCode("SF", 2, 0))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
