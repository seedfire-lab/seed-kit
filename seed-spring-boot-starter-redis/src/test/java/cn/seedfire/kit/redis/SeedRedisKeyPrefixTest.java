package cn.seedfire.kit.redis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SeedRedisKeyPrefixTest {

    @Test
    void normalizesPrefixWithAndWithoutTrailingColon() {
        SeedRedisKeyPrefix withoutColon = SeedRedisKeyPrefix.of("seednotify");
        SeedRedisKeyPrefix withColon = SeedRedisKeyPrefix.of("seednotify:");
        SeedRedisKeyPrefix stripped = SeedRedisKeyPrefix.of("  seed_pay-01:  ");

        assertThat(withoutColon.rawPrefix()).isEqualTo("seednotify:");
        assertThat(withColon.rawPrefix()).isEqualTo("seednotify:");
        assertThat(withoutColon).isEqualTo(withColon);
        assertThat(withoutColon.hashCode()).isEqualTo(withColon.hashCode());
        assertThat(withoutColon.toString()).isEqualTo("seednotify:");
        assertThat(stripped.rawPrefix()).isEqualTo("seed_pay-01:");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            "   ",
            "a",
            "SeedNotify",
            "seednotify::",
            "seed:notify",
            "seed*notify",
            "-seednotify",
            "_seednotify",
            "seed notify",
            "seednotify_12345678901234567890123" // 34 chars > 32
    })
    void rejectsInvalidPrefixes(String invalid) {
        assertThatThrownBy(() -> SeedRedisKeyPrefix.of(invalid))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rejectsNullPrefix() {
        assertThatThrownBy(() -> SeedRedisKeyPrefix.of(null))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void buildsKeysAndAllowsColonOnlyInFinalSegment() {
        SeedRedisKeyPrefix prefix = SeedRedisKeyPrefix.of("seedpay:");

        assertThat(prefix.key("lock", "order-1001")).isEqualTo("seedpay:lock:order-1001");
        assertThat(prefix.key("lock", "pay:order:1001")).isEqualTo("seedpay:lock:pay:order:1001");
        assertThat(prefix.key("rl", "login:2001:db8::1")).isEqualTo("seedpay:rl:login:2001:db8::1");
        assertThat(prefix.key("rl", "::1")).isEqualTo("seedpay:rl:::1");
        assertThat(prefix.key("nonce", "app_01", "n:1")).isEqualTo("seedpay:nonce:app_01:n:1");

        // Non-final segment containing ':' must be rejected to prevent sub-namespace collision
        assertThatThrownBy(() -> prefix.key("nonce", "app:01", "xyz"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Non-final");
        assertThatThrownBy(() -> prefix.key("lock:sub", "order-1"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rejectsEmptyOrIllegalSegments() {
        SeedRedisKeyPrefix prefix = SeedRedisKeyPrefix.of("seedops");

        assertThatThrownBy(() -> prefix.key((String[]) null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> prefix.key()).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> prefix.key("lock", null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> prefix.key("lock", "")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> prefix.key("lock", "has space")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> prefix.key("lock", "line\nbreak")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> prefix.key("lock", "ctrl\u0000char")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> prefix.key("lock", "c1\u0085ctrl")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> prefix.key("lock", "nbsp\u00A0space")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> prefix.key("lock", "glob*")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> prefix.key("lock", "glob?")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> prefix.key("lock", "glob[a]")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void checksNamespaceMembershipAndRequiresNamespaced() {
        SeedRedisKeyPrefix prefix = SeedRedisKeyPrefix.of("seedfin");

        assertThat(prefix.belongsToNamespace("seedfin:lock:a")).isTrue();
        assertThat(prefix.belongsToNamespace("seedfin:")).isFalse();
        assertThat(prefix.belongsToNamespace("seedfin")).isFalse();
        assertThat(prefix.belongsToNamespace("seedpay:lock:a")).isFalse();
        assertThat(prefix.belongsToNamespace(null)).isFalse();

        assertThat(prefix.requireNamespaced("seedfin:lock:a")).isEqualTo("seedfin:lock:a");
        assertThatThrownBy(() -> prefix.requireNamespaced(null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> prefix.requireNamespaced("seedfin:")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> prefix.requireNamespaced("other:lock:a")).isInstanceOf(IllegalArgumentException.class);
    }
}
