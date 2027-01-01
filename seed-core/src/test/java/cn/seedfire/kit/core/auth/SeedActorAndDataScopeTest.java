package cn.seedfire.kit.core.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;

import org.junit.jupiter.api.Test;

import cn.seedfire.kit.core.api.CommonErrorCodes;
import cn.seedfire.kit.core.crypto.SeedSignatureHeaders;

class SeedActorAndDataScopeTest {

    @Test
    void principalTypeDistinguishesGatewayContextTypes() {
        assertThat(SeedPrincipalType.ADMIN.isGatewayContextType()).isTrue();
        assertThat(SeedPrincipalType.USER.isGatewayContextType()).isTrue();
        assertThat(SeedPrincipalType.OPEN_APP.isGatewayContextType()).isTrue();
        assertThat(SeedPrincipalType.ANONYMOUS.isGatewayContextType()).isTrue();
        assertThat(SeedPrincipalType.SERVICE.isGatewayContextType()).isFalse();
        assertThat(SeedPrincipalType.SYSTEM.isGatewayContextType()).isFalse();
    }

    @Test
    void actorFactoriesInvariantsAndInternalActorHeaderContract() {
        assertThat(SeedActor.ANONYMOUS.authenticated()).isFalse();
        assertThat(SeedActor.ANONYMOUS.toInternalActorHeader()).isNull();

        assertThat(SeedActor.admin("1001").authenticated()).isTrue();
        assertThat(SeedActor.admin("1001").toInternalActorHeader()).isEqualTo("admin:1001");
        assertThat(SeedActor.user("01JGQX8K9V3M4N5P6Q7R8S9T0U").toInternalActorHeader())
                .isEqualTo("user:01JGQX8K9V3M4N5P6Q7R8S9T0U");
        assertThat(SeedActor.openApp("ak_demo").toInternalActorHeader()).isEqualTo("open:ak_demo");
        assertThat(SeedActor.service("seedgate").toInternalActorHeader()).isEqualTo("service:seedgate");
        assertThat(SeedActor.system("seedpay").toInternalActorHeader()).isEqualTo("system:seedpay");

        // Defensive copy of roles
        Set<String> mutableRoles = new HashSet<>(Set.of("seedpay_admin"));
        var actor = new SeedActor(SeedPrincipalType.ADMIN, " 1001 ", " sess_01 ", mutableRoles, " 99 ");
        mutableRoles.add("hacked");
        assertThat(actor.subjectId()).isEqualTo("1001");
        assertThat(actor.sessionId()).isEqualTo("sess_01");
        assertThat(actor.impersonator()).isEqualTo("99");
        assertThat(actor.roles()).containsExactly("seedpay_admin");

        // Invariant checks
        assertThatThrownBy(() -> new SeedActor(SeedPrincipalType.ANONYMOUS, "1", null, Set.of(), null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SeedActor(SeedPrincipalType.ANONYMOUS, null, "sess_1", Set.of(), null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SeedActor(SeedPrincipalType.ANONYMOUS, null, null, Set.of("r"), null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SeedActor(SeedPrincipalType.USER, "   ", null, Set.of(), null))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void dataScopeAndContextClaimsAndNewCoreConstants() {
        assertThat(SeedDataScope.ALL.scopeType()).isEqualTo(SeedDataScope.ScopeType.ALL);
        assertThat(SeedDataScope.ALL.deptIds()).isEmpty();
        assertThat(SeedDataScope.SELF.scopeType()).isEqualTo(SeedDataScope.ScopeType.SELF);

        var customScope = new SeedDataScope(SeedDataScope.ScopeType.CUSTOM_DEPTS, Set.of(10L, 20L));
        assertThat(customScope.deptIds()).containsExactlyInAnyOrder(10L, 20L);
        assertThatThrownBy(() -> customScope.deptIds().add(30L)).isInstanceOf(UnsupportedOperationException.class);

        Instant now = Instant.ofEpochSecond(1_800_000_000L);
        var claims = new SeedContextClaims(
                Ed25519ContextJwtCodec.EXPECTED_ISSUER,
                "seedpay",
                "01JGQXB7M2N3P4Q5R6S7T8V9W0",
                SeedPrincipalType.ADMIN,
                "1001",
                "sess_01J",
                Set.of("seedpay_admin"),
                null,
                now,
                now.plusSeconds(60));
        assertThat(claims.toActor()).isEqualTo(new SeedActor(
                SeedPrincipalType.ADMIN, "1001", "sess_01J", Set.of("seedpay_admin"), null));

        var anonClaims = new SeedContextClaims(
                Ed25519ContextJwtCodec.EXPECTED_ISSUER,
                "seedpay",
                "01JGQXB7M2N3P4Q5R6S7T8V9W1",
                SeedPrincipalType.ANONYMOUS,
                null,
                null,
                Set.of(),
                null,
                now,
                now.plusSeconds(60));
        assertThat(anonClaims.toActor()).isSameAs(SeedActor.ANONYMOUS);

        assertThatThrownBy(() -> new SeedContextClaims(
                "seed-gate", "seedpay", "jti1", SeedPrincipalType.SERVICE, "seedpay", null, Set.of(), null,
                now, now.plusSeconds(60)))
                .isInstanceOf(IllegalArgumentException.class);

        assertThat(CommonErrorCodes.APP_FORBIDDEN).isEqualTo("APP_FORBIDDEN");
        assertThat(CommonErrorCodes.AUTH_UNAVAILABLE).isEqualTo("AUTH_UNAVAILABLE");
        assertThat(SeedSignatureHeaders.INTERNAL_ACTOR_HEADER).isEqualTo("X-Seed-Internal-Actor");
        assertThat(SeedSignatureHeaders.INNER_DEFAULTS.appKeyHeader()).isEqualTo("X-Seed-Service-Id");
        assertThat(SeedSignatureHeaders.INNER_DEFAULTS.signatureHeader()).isEqualTo("X-Seed-Signature");
    }
}
