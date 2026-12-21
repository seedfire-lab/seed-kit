package cn.seedfire.kit.core.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.lang.reflect.Method;
import java.time.Instant;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

class AuthPrincipalTest {

    @Test
    void normalizesFieldsAndDefaultsAuthSourceToLocal() {
        Instant issued = Instant.ofEpochSecond(1_700_000_000L);
        Instant expire = Instant.ofEpochSecond(1_700_003_600L);

        AuthPrincipal principal = new AuthPrincipal(
                "  1001  ",
                "  alice ",
                " admin ",
                "   ",
                "  jti-1 ",
                issued,
                expire
        );

        assertThat(principal.subjectId()).isEqualTo("1001");
        assertThat(principal.username()).isEqualTo("alice");
        assertThat(principal.role()).isEqualTo("ADMIN");
        assertThat(principal.authSource()).isEqualTo(AuthSources.LOCAL);
        assertThat(principal.tokenId()).isEqualTo("jti-1");
        assertThat(principal.admin()).isTrue();
        assertThat(principal.viewer()).isFalse();
        assertThat(principal.hasRole("admin")).isTrue();
        assertThat(principal.hasRole("  ADMIN ")).isTrue();
        assertThat(principal.hasRole(null)).isFalse();
        assertThat(principal.hasRole("   ")).isFalse();
    }

    @Test
    void factoryAndRoleHelpersWorkForViewerAndSeedAuth() {
        AuthPrincipal viewer = AuthPrincipal.of("demo-1", "guest", "viewer", "seed_auth");
        assertThat(viewer.authSource()).isEqualTo(AuthSources.SEED_AUTH);
        assertThat(viewer.viewer()).isTrue();
        assertThat(viewer.admin()).isFalse();
        assertThat(viewer.tokenId()).isNull();
        assertThat(viewer.issuedAt()).isNull();
        assertThat(viewer.expireAt()).isNull();

        AuthPrincipal blankTokenId = new AuthPrincipal("u1", "bob", "USER", AuthSources.DEMO, "   ", null, null);
        assertThat(blankTokenId.tokenId()).isNull();
        assertThat(blankTokenId.authSource()).isEqualTo(AuthSources.DEMO);
    }

    @Test
    void rejectsBlankRequiredFieldsAndInvalidTimeRange() {
        assertThatThrownBy(() -> AuthPrincipal.of(" ", "alice", "ADMIN", AuthSources.LOCAL))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AuthPrincipal.of("1", "", "ADMIN", AuthSources.LOCAL))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AuthPrincipal.of("1", "alice", null, AuthSources.LOCAL))
                .isInstanceOf(IllegalArgumentException.class);

        Instant t1 = Instant.ofEpochSecond(2000L);
        Instant t0 = Instant.ofEpochSecond(1000L);
        assertThatThrownBy(() -> new AuthPrincipal("1", "alice", "ADMIN", AuthSources.LOCAL, "j1", t1, t0))
                .isInstanceOf(IllegalArgumentException.class);

        // expireAt == issuedAt is allowed
        AuthPrincipal boundary = new AuthPrincipal("1", "alice", "ADMIN", AuthSources.LOCAL, "j1", t1, t1);
        assertThat(boundary.expireAt()).isEqualTo(t1);
    }

    @Test
    void exposesNoJavaBeanGettersThatPolluteJsonSerialization() {
        var beanAccessors = Arrays.stream(AuthPrincipal.class.getDeclaredMethods())
                .map(Method::getName)
                .filter(name -> name.matches("^(get|is)[A-Z].*"))
                .toList();
        assertThat(beanAccessors).isEmpty();
    }
}
