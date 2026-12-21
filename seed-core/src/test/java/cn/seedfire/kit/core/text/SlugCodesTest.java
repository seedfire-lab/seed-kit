package cn.seedfire.kit.core.text;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class SlugCodesTest {

    @Test
    void validatesSlugBoundaries() {
        assertThat(SlugCodes.isValid("ab")).isTrue();
        assertThat(SlugCodes.isValid("seedgate-console")).isTrue();
        assertThat(SlugCodes.isValid("notify_v1-01")).isTrue();
        assertThat(SlugCodes.isValid("a" + "b".repeat(63))).isTrue(); // 64 chars

        assertThat(SlugCodes.isValid(null)).isFalse();
        assertThat(SlugCodes.isValid("a")).isFalse(); // 1 char
        assertThat(SlugCodes.isValid("a" + "b".repeat(64))).isFalse(); // 65 chars
        assertThat(SlugCodes.isValid("SeedGate")).isFalse();
        assertThat(SlugCodes.isValid("-leading")).isFalse();
        assertThat(SlugCodes.isValid("_leading")).isFalse();
        assertThat(SlugCodes.isValid("has space")).isFalse();
    }

    @Test
    void requireValidAndNormalizeEnforceContractWithFieldName() {
        assertThat(SlugCodes.requireValid("seedpay", "routeCode")).isEqualTo("seedpay");
        assertThat(SlugCodes.normalize("  SeedPay_V1  ", "routeCode")).isEqualTo("seedpay_v1");

        assertThatThrownBy(() -> SlugCodes.requireValid("SeedPay", "routeCode"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("routeCode");
        assertThatThrownBy(() -> SlugCodes.normalize("  -bad  ", "templateCode"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("templateCode");
        assertThatThrownBy(() -> SlugCodes.normalize(null, "channelCode"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("channelCode");
    }
}
