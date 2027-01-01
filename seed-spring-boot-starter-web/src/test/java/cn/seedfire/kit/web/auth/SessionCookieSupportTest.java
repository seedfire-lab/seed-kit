package cn.seedfire.kit.web.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;

import jakarta.servlet.http.Cookie;

import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseCookie;
import org.springframework.mock.web.MockHttpServletRequest;

class SessionCookieSupportTest {

    @Test
    void normalizesCookiePathsAndRejectsInjectionCharacters() {
        assertThat(SessionCookieSupport.resolveCookiePath(null)).isEqualTo("/");
        assertThat(SessionCookieSupport.resolveCookiePath("")).isEqualTo("/");
        assertThat(SessionCookieSupport.resolveCookiePath("   ")).isEqualTo("/");
        assertThat(SessionCookieSupport.resolveCookiePath("/")).isEqualTo("/");
        assertThat(SessionCookieSupport.resolveCookiePath("///")).isEqualTo("/");
        assertThat(SessionCookieSupport.resolveCookiePath("/console/")).isEqualTo("/console");
        assertThat(SessionCookieSupport.resolveCookiePath("console/")).isEqualTo("/console");
        assertThat(SessionCookieSupport.resolveCookiePath("/console///")).isEqualTo("/console");

        assertThatThrownBy(() -> SessionCookieSupport.resolveCookiePath("/console;HttpOnly=false"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SessionCookieSupport.resolveCookiePath("/console\r\nX-Evil: 1"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SessionCookieSupport.resolveCookiePath("/console path"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void validatesCookieSpecAndBuildsSessionAndExpiredCookies() {
        SessionCookieSupport.CookieSpec spec = new SessionCookieSupport.CookieSpec(
                "SG_CONSOLE_SESSION", true, "strict", "/console/");
        assertThat(spec.sameSite()).isEqualTo("Strict");
        assertThat(spec.contextPath()).isEqualTo("/console");

        ResponseCookie session = SessionCookieSupport.buildSessionCookie(spec, "jwt-token-val", 3600L);
        assertThat(session.getName()).isEqualTo("SG_CONSOLE_SESSION");
        assertThat(session.getValue()).isEqualTo("jwt-token-val");
        assertThat(session.isHttpOnly()).isTrue();
        assertThat(session.isSecure()).isTrue();
        assertThat(session.getSameSite()).isEqualTo("Strict");
        assertThat(session.getPath()).isEqualTo("/console");
        assertThat(session.getMaxAge()).isEqualTo(Duration.ofSeconds(3600L));

        ResponseCookie expired = SessionCookieSupport.buildExpiredCookie(spec);
        assertThat(expired.getValue()).isEmpty();
        assertThat(expired.getPath()).isEqualTo("/console");
        assertThat(expired.getMaxAge()).isEqualTo(Duration.ZERO);
        assertThat(expired.isHttpOnly()).isTrue();
        assertThat(expired.isSecure()).isTrue();
        assertThat(expired.getSameSite()).isEqualTo("Strict");

        // Blank SameSite defaults to Lax; SameSite=None requires secure=true
        assertThat(new SessionCookieSupport.CookieSpec("SID", false, "  ", "/").sameSite()).isEqualTo("Lax");
        assertThatThrownBy(() -> new SessionCookieSupport.CookieSpec("SID", false, "None", "/"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(new SessionCookieSupport.CookieSpec("SID", true, "none", "/").sameSite()).isEqualTo("None");
        assertThat(SessionCookieSupport.CookieSpec.lax("SID", false, "").sameSite()).isEqualTo("Lax");

        // Illegal/blank cookie name, SameSite, or cookie value rejected
        assertThatThrownBy(() -> new SessionCookieSupport.CookieSpec("   ", false, "Lax", "/"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SessionCookieSupport.CookieSpec("BAD NAME", false, "Lax", "/"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SessionCookieSupport.CookieSpec("SID", false, "Unknown", "/"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SessionCookieSupport.buildSessionCookie(spec, "abc;HttpOnly=false", 60))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SessionCookieSupport.buildSessionCookie(spec, "abc\r\nSet-Cookie: evil=1", 60))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SessionCookieSupport.buildSessionCookie(spec, "has space", 60))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void extractsCookiesSafelyFromServletRequest() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        assertThat(SessionCookieSupport.extractCookie(request, "SID")).isNull();

        request.setCookies(new Cookie("OTHER", "1"), new Cookie("SID", "abc-123"));
        assertThat(SessionCookieSupport.extractCookie(request, "SID")).isEqualTo("abc-123");
        assertThat(SessionCookieSupport.extractCookie(request, "MISSING")).isNull();
        assertThat(SessionCookieSupport.extractCookie(null, "SID")).isNull();
        assertThat(SessionCookieSupport.extractCookie(request, "  ")).isNull();
    }

    @Test
    void supportsDomainHostAndSecurePrefixInvariantsAndNewFactories() {
        // 1. hostLax / hostStrict factories
        var adminSpec = SessionCookieSupport.CookieSpec.hostLax("__Host-seed-admin-token");
        assertThat(adminSpec.secure()).isTrue();
        assertThat(adminSpec.sameSite()).isEqualTo("Lax");
        assertThat(adminSpec.contextPath()).isEqualTo("/");
        assertThat(adminSpec.domain()).isNull();

        var strictSpec = SessionCookieSupport.CookieSpec.hostStrict("__Host-strict-token");
        assertThat(strictSpec.sameSite()).isEqualTo("Strict");
        assertThat(strictSpec.domain()).isNull();

        // 2. crossSubdomainLax factory builds session & expired cookies with matching Domain
        var crossSpec = SessionCookieSupport.CookieSpec.crossSubdomainLax("seed-user-token", true, ".seedfire.cn");
        assertThat(crossSpec.domain()).isEqualTo(".seedfire.cn");
        var crossSession = SessionCookieSupport.buildSessionCookie(crossSpec, "u-tok-1", 604800L);
        assertThat(crossSession.getDomain()).isEqualTo(".seedfire.cn");
        assertThat(crossSession.getPath()).isEqualTo("/");
        assertThat(crossSession.getSameSite()).isEqualTo("Lax");
        var crossExpired = SessionCookieSupport.buildExpiredCookie(crossSpec);
        assertThat(crossExpired.getDomain()).isEqualTo(".seedfire.cn");
        assertThat(crossExpired.getMaxAge()).isEqualTo(Duration.ZERO);

        // 3. __Host- invariants: secure=true, path="/", domain=null
        assertThatThrownBy(() -> new SessionCookieSupport.CookieSpec("__Host-bad", false, "Lax", "/", null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SessionCookieSupport.CookieSpec("__Host-bad", true, "Lax", "/admin", null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SessionCookieSupport.CookieSpec("__Host-bad", true, "Lax", "/", ".seedfire.cn"))
                .isInstanceOf(IllegalArgumentException.class);

        // 4. __Secure- invariant: secure=true
        assertThatThrownBy(() -> new SessionCookieSupport.CookieSpec("__Secure-bad", false, "Lax", "/", null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(new SessionCookieSupport.CookieSpec("__Secure-ok", true, "Lax", "/hub", ".seedfire.cn").domain())
                .isEqualTo(".seedfire.cn");

        // 5. Invalid domain formats rejected
        assertThatThrownBy(() -> SessionCookieSupport.CookieSpec.crossSubdomainLax("SID", true, "  "))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SessionCookieSupport.CookieSpec("SID", true, "Lax", "/", ".seedfire.cn;Path=/"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SessionCookieSupport.CookieSpec("SID", true, "Lax", "/", "bad..domain"))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
