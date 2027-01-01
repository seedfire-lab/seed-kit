package cn.seedfire.kit.web.auth;

import java.time.Duration;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.ResponseCookie;

/**
 * 面向同域多子路径部署（如 {@code /console}、{@code /notify}、{@code /pay}）的 HttpOnly 会话 Cookie 构造与提取工具。
 *
 * <p><b>安全契约</b>：
 * <ul>
 *   <li>强制 {@code HttpOnly=true} 不可关闭，抵御 XSS 窃取会话令牌；</li>
 *   <li>构造 {@link CookieSpec} 时拒绝 {@code SameSite=None} 与 {@code secure=false} 的非法组合（否则浏览器将静默丢弃 Cookie）；</li>
 *   <li>通过 {@link #resolveCookiePath(String)} 归一化子路径并拦截分号与控制字符，防止跨子路径泄漏与 Header 注入。</li>
 * </ul>
 */
public final class SessionCookieSupport {

    private static final Pattern COOKIE_NAME_PATTERN =
            Pattern.compile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$");                                    // RFC 6265 Cookie 名称字符集
    private static final Pattern COOKIE_VALUE_PATTERN =
            Pattern.compile("^[\\x21\\x23-\\x2B\\x2D-\\x3A\\x3C-\\x5B\\x5D-\\x7E]*$");              // RFC 6265 cookie-octet 字符集
    private static final Pattern COOKIE_DOMAIN_PATTERN =
            Pattern.compile("^\\.?[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"); // 合法 Cookie Domain 主机名格式

    private SessionCookieSupport() {
    }

    /** 不可变会话 Cookie 规格（{@code HttpOnly} 恒为 {@code true}）。 */
    public record CookieSpec(
            String name,          // Cookie 名称（须符合 RFC 6265 token 字符集）
            boolean secure,       // 是否仅限 HTTPS 传输
            String sameSite,      // Strict / Lax / None（空白默认 Lax；None 要求 secure=true）
            String contextPath,   // 应用上下文子路径（自动经 resolveCookiePath 归一化）
            String domain         // 可选作用域（null 表示 Host-Only；如 ".seedfire.cn"）
    ) {
        public CookieSpec {
            if (name == null || name.isBlank()) {
                throw new IllegalArgumentException("cookie name must not be blank");
            }
            var cleanName = name.strip();
            if (!COOKIE_NAME_PATTERN.matcher(cleanName).matches()) {
                throw new IllegalArgumentException("cookie name contains illegal characters: " + name);
            }
            name = cleanName;
            sameSite = normalizeSameSite(sameSite);
            if ("None".equals(sameSite) && !secure) {
                throw new IllegalArgumentException("SameSite=None requires secure=true");
            }
            contextPath = resolveCookiePath(contextPath);
            domain = normalizeDomain(domain);

            // RFC 6265bis Cookie 前缀不变量强护栏
            if (name.startsWith("__Host-")) {
                if (!secure || !"/".equals(contextPath) || domain != null) {
                    throw new IllegalArgumentException(
                            "__Host- cookie requires secure=true, path=\"/\", and domain=null: " + name);
                }
            } else if (name.startsWith("__Secure-") && !secure) {
                throw new IllegalArgumentException("__Secure- cookie requires secure=true: " + name);
            }
        }

        /** 保留 4 参向后兼容构造器（{@code domain = null}，Host-Only）。 */
        public CookieSpec(String name, boolean secure, String sameSite, String contextPath) {
            this(name, secure, sameSite, contextPath, null);
        }

        /** 快捷构造 {@code SameSite=Lax} 的会话 Cookie 规格。 */
        public static CookieSpec lax(String name, boolean secure, String contextPath) {
            return new CookieSpec(name, secure, "Lax", contextPath, null);
        }

        /**
         * 快捷构造 {@code SameSite=Lax} + Host-Only Cookie 规格（B 端 {@code __Host-seed-admin-token} 标准工厂）。
         *
         * @since 0.5.3
         */
        public static CookieSpec hostLax(String name) {
            return new CookieSpec(name, true, "Lax", "/", null);
        }

        /**
         * 快捷构造 {@code SameSite=Strict} + Host-Only Cookie 规格（适用于无跨站顶层导航需求的高敏场景）。
         *
         * @since 0.5.3
         */
        public static CookieSpec hostStrict(String name) {
            return new CookieSpec(name, true, "Strict", "/", null);
        }

        /**
         * 快捷构造 {@code SameSite=Lax} + 跨子域 Cookie 规格（适用于 {@code SeedAuth} 跨子域 C 端会话）。
         *
         * @since 0.5.3
         */
        public static CookieSpec crossSubdomainLax(String name, boolean secure, String domain) {
            if (domain == null || domain.isBlank()) {
                throw new IllegalArgumentException("crossSubdomainLax requires a non-blank domain");
            }
            return new CookieSpec(name, secure, "Lax", "/", domain);
        }
    }

    /**
     * 构造带有效期的 {@code HttpOnly} 会话 Cookie。
     *
     * <p>对 {@code value} 强制校验 RFC 6265 {@code cookie-octet} 字符集（拒绝 {@code ;}、{@code \r}、{@code \n}、空白及控制字符），
     * 防止非 JWT 外部输入引发 {@code Set-Cookie} 响应拆分注入。
     *
     * @param spec          Cookie 规格（非 {@code null}）
     * @param value         Cookie 值（非 {@code null} 且符合 RFC 6265 cookie-octet）
     * @param maxAgeSeconds 有效期（秒，须 {@code >= 0}）
     * @return 构建完成的 {@link ResponseCookie}
     */
    public static ResponseCookie buildSessionCookie(CookieSpec spec, String value, long maxAgeSeconds) {
        Objects.requireNonNull(spec, "spec must not be null");
        Objects.requireNonNull(value, "value must not be null");
        if (!COOKIE_VALUE_PATTERN.matcher(value).matches()) {
            throw new IllegalArgumentException("cookie value contains illegal RFC 6265 characters");
        }
        if (maxAgeSeconds < 0) {
            throw new IllegalArgumentException("maxAgeSeconds must not be negative: " + maxAgeSeconds);
        }
        var builder = ResponseCookie.from(spec.name(), value)
                .httpOnly(true)
                .secure(spec.secure())
                .sameSite(spec.sameSite())
                .path(spec.contextPath())
                .maxAge(maxAgeSeconds);
        if (spec.domain() != null) {
            builder.domain(spec.domain());
        }
        return builder.build();
    }

    /** 构造用于登出清除的过期 Cookie（{@code value=""}、{@code maxAge=0}，严格保持与原 {@link CookieSpec} 相同的 {@code path}/{@code domain} 等属性）。 */
    public static ResponseCookie buildExpiredCookie(CookieSpec spec) {
        Objects.requireNonNull(spec, "spec must not be null");
        var builder = ResponseCookie.from(spec.name(), "")
                .httpOnly(true)
                .secure(spec.secure())
                .sameSite(spec.sameSite())
                .path(spec.contextPath())
                .maxAge(Duration.ZERO);
        if (spec.domain() != null) {
            builder.domain(spec.domain());
        }
        return builder.build();
    }

    /**
     * 归一化 Cookie {@code Path}：自动补齐前导 {@code /}、剥离末尾多余 {@code /}
     * （如 {@code "console/"} → {@code "/console"}、{@code "/console///"} → {@code "/console"}、空或 {@code "/"} → {@code "/"}），
     * 并拒绝包含分号、空白或控制字符的非法路径。
     */
    public static String resolveCookiePath(String contextPath) {
        if (contextPath == null || contextPath.isBlank()) {
            return "/";
        }
        var normalizedPath = contextPath.strip();
        for (int i = 0; i < normalizedPath.length(); i++) {
            char ch = normalizedPath.charAt(i);
            if (ch <= 0x1F || ch == 0x7F || ch == ';' || Character.isWhitespace(ch)) {
                throw new IllegalArgumentException("cookie contextPath contains illegal characters: " + contextPath);
            }
        }
        if (!normalizedPath.startsWith("/")) {
            normalizedPath = "/" + normalizedPath;
        }
        while (normalizedPath.length() > 1 && normalizedPath.endsWith("/")) {
            normalizedPath = normalizedPath.substring(0, normalizedPath.length() - 1);
        }
        return normalizedPath;
    }

    /** 从 Servlet 请求中按名称提取 Cookie 值（未找到或参数为空返回 {@code null}）。 */
    public static String extractCookie(HttpServletRequest request, String cookieName) {
        if (request == null || cookieName == null || cookieName.isBlank()) {
            return null;
        }
        Cookie[] cookies = request.getCookies();
        if (cookies == null || cookies.length == 0) {
            return null;
        }
        var targetName = cookieName.strip();
        for (Cookie cookie : cookies) {
            if (cookie != null && targetName.equals(cookie.getName())) {
                return cookie.getValue();
            }
        }
        return null;
    }

    private static String normalizeSameSite(String sameSite) {
        if (sameSite == null || sameSite.isBlank()) {
            return "Lax";
        }
        return switch (sameSite.strip().toLowerCase(Locale.ROOT)) {
            case "strict" -> "Strict";
            case "lax" -> "Lax";
            case "none" -> "None";
            default -> throw new IllegalArgumentException("Unsupported SameSite attribute: " + sameSite);
        };
    }

    private static String normalizeDomain(String domain) {
        if (domain == null || domain.isBlank()) {
            return null;
        }
        var stripped = domain.strip();
        if (!COOKIE_DOMAIN_PATTERN.matcher(stripped).matches()) {
            throw new IllegalArgumentException("cookie domain contains illegal characters or format: " + domain);
        }
        return stripped;
    }
}
