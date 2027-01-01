package cn.seedfire.kit.core.auth;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Set;

import org.junit.jupiter.api.Test;

class SafeRedirectValidatorTest {

    @Test
    void validatesRelativePathsWhitelistedHttpsAndBlocksOpenRedirects() {
        var validator = new SafeRedirectValidator(Set.of("seedfire.cn"), Set.of("seedfire.cn"));

        // Safe relative paths
        assertThat(validator.isSafe("/")).isTrue();
        assertThat(validator.isSafe("/hub/")).isTrue();
        assertThat(validator.isSafe("/market/orders?page=1&next=%2Fhub%2F#top")).isTrue();
        assertThat(validator.sanitizeOrDefault("  /admin/portal  ", "/admin/")).isEqualTo("/admin/portal");

        // Safe whitelisted HTTPS hosts & subdomains
        assertThat(validator.isSafe("https://seedfire.cn/hub/")).isTrue();
        assertThat(validator.isSafe("https://market.seedfire.cn/orders")).isTrue();
        assertThat(validator.isSafe("https://a.b.seedfire.cn/admin/")).isTrue();

        // Blocked protocol-relative, backslash, control chars, userinfo, non-HTTPS, evil domains
        assertThat(validator.isSafe(null)).isFalse();
        assertThat(validator.isSafe("   ")).isFalse();
        assertThat(validator.isSafe("//evil.com/phish")).isFalse();
        assertThat(validator.isSafe("/\\evil.com")).isFalse();
        assertThat(validator.isSafe("/hub\\evil")).isFalse();
        assertThat(validator.isSafe("/hub/\r\nSet-Cookie: a=1")).isFalse();
        assertThat(validator.isSafe("javascript:alert(1)")).isFalse();
        assertThat(validator.isSafe("data:text/html,<script>alert(1)</script>")).isFalse();
        assertThat(validator.isSafe("vbscript:msgbox(1)")).isFalse();
        assertThat(validator.isSafe("http://seedfire.cn/hub/")).isFalse();
        assertThat(validator.isSafe("https://evilseedfire.cn/hub/")).isFalse();
        assertThat(validator.isSafe("https://seedfire.cn.evil.com/hub/")).isFalse();
        assertThat(validator.isSafe("https://seedfire.cn@evil.com/hub/")).isFalse();
        assertThat(validator.isSafe("https://evil.com\\@seedfire.cn/hub/")).isFalse();
        assertThat(validator.isSafe("https://seedfire.cn./hub/")).isFalse();
        assertThat(validator.isSafe("http://localhost:5180/hub/")).isFalse();

        assertThat(validator.sanitizeOrDefault("https://evil.com", "/hub/")).isEqualTo("/hub/");
    }

    @Test
    void allowLocalhostHttpFlagAllowsLoopbackHttpOnly() {
        var devValidator = new SafeRedirectValidator(Set.of("seedfire.cn"), Set.of("seedfire.cn"), true);

        assertThat(devValidator.isSafe("http://localhost:5180/hub/")).isTrue();
        assertThat(devValidator.isSafe("http://127.0.0.1:5185/admin/")).isTrue();
        assertThat(devValidator.isSafe("http://[::1]:5180/hub/")).isTrue();

        // Still rejects non-loopback HTTP and evil hosts
        assertThat(devValidator.isSafe("http://seedfire.cn/hub/")).isFalse();
        assertThat(devValidator.isSafe("http://evil.com/hub/")).isFalse();
        assertThat(devValidator.isSafe("http://localhost@evil.com/hub/")).isFalse();
    }
}
