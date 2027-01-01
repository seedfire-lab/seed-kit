package cn.seedfire.kit.core.auth;

import java.net.URI;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/**
 * 登录后跳转地址安全校验器（防开放重定向、协议注入与反斜杠绕过）。
 *
 * <p>供 {@code SeedAuth}（{@code /hub/login?redirect=...}）、{@code SeedAdmin}（{@code /admin/login?redirect=...}）
 * 与 {@code SeedGate} 共用。
 *
 * @since 0.5.3
 */
public final class SafeRedirectValidator {

    private final Set<String> allowedHosts;         // 允许跳转的完整主机名白名单（小写）
    private final Set<String> allowSubdomainsOf;    // 允许任意子域名的根域名集合（小写，无前导点）
    private final boolean allowLocalhostHttp;       // 本地开发模式是否放行 localhost / loopback 的 HTTP 地址

    /** 生产默认构造（禁止 {@code localhost} HTTP 地址）。 */
    public SafeRedirectValidator(Set<String> allowedHosts, Set<String> allowSubdomainsOf) {
        this(allowedHosts, allowSubdomainsOf, false);
    }

    /**
     * 完整构造函数。
     *
     * @param allowedHosts       允许跳转的完整主机名白名单（如 {@code "seedfire.cn"}、{@code "app.seedfire.cn"}）
     * @param allowSubdomainsOf  允许任意子域名的根域名集合（如 {@code "seedfire.cn"}，精确匹配或以 {@code ".seedfire.cn"} 结尾）
     * @param allowLocalhostHttp 本地开发模式是否放行 {@code localhost} / loopback 的 HTTP 地址（默认 {@code false}）
     */
    public SafeRedirectValidator(Set<String> allowedHosts,
                                 Set<String> allowSubdomainsOf,
                                 boolean allowLocalhostHttp) {
        this.allowedHosts = normalizeHosts(allowedHosts, false);
        this.allowSubdomainsOf = normalizeHosts(allowSubdomainsOf, true);
        this.allowLocalhostHttp = allowLocalhostHttp;
    }

    /**
     * 校验 {@code redirectUrl} 是否安全合法：
     * <ol>
     *   <li>允许以单 {@code "/"} 开头的站内相对路径（拒绝协议相对路径 {@code "//"}、反斜杠 {@code "/\\"} 及控制字符）；</li>
     *   <li>允许 HTTPS（{@code allowLocalhostHttp=true} 时放行本机回环 HTTP）且主机名命中白名单的绝对地址（拒绝含 {@code "@"} 的 userinfo）；</li>
     *   <li>拒绝 {@code javascript:}、{@code data:}、{@code vbscript:} 等任意非 HTTP(S) 协议。</li>
     * </ol>
     */
    public boolean isSafe(String redirectUrl) {
        var candidate = precheckAndStrip(redirectUrl);
        if (candidate == null) {
            return false;
        }
        if (candidate.startsWith("/")) {
            return isSafeRelativePath(candidate);
        }
        return isSafeAbsoluteUrl(candidate);
    }

    /** 合法时返回归一化（去除首尾空格）后的 {@code redirectUrl}，否则回退为 {@code defaultFallback}（如 {@code "/hub/"}）。 */
    public String sanitizeOrDefault(String redirectUrl, String defaultFallback) {
        var candidate = precheckAndStrip(redirectUrl);
        if (candidate != null && (candidate.startsWith("/") ? isSafeRelativePath(candidate) : isSafeAbsoluteUrl(candidate))) {
            return candidate;
        }
        return defaultFallback;
    }

    // ---------- 内部校验逻辑 ----------

    private static String precheckAndStrip(String redirectUrl) {
        if (redirectUrl == null || redirectUrl.isBlank()) {
            return null;
        }
        // 原始字符串先拦截控制字符（含 \r \n \t），防止 CRLF 或 Tab 绕过
        for (int i = 0; i < redirectUrl.length(); i++) {
            char ch = redirectUrl.charAt(i);
            if (ch <= 0x1F || ch == 0x7F) {
                return null;
            }
        }
        var stripped = redirectUrl.strip();
        for (int i = 0; i < stripped.length(); i++) {
            if (Character.isWhitespace(stripped.charAt(i))) {
                return null;
            }
        }
        return stripped;
    }

    private static boolean isSafeRelativePath(String candidate) {
        if (candidate.length() >= 2) {
            char second = candidate.charAt(1);
            if (second == '/' || second == '\\') {
                return false;
            }
        }
        // 路径部分严禁反斜杠，防浏览器按 WHATWG URL 规则转为斜杠引发协议相对重定向
        int pathEnd = findAuthorityOrPathEnd(candidate, 0);
        return candidate.indexOf('\\', 0) < 0 || candidate.indexOf('\\', 0) >= pathEnd;
    }

    private boolean isSafeAbsoluteUrl(String candidate) {
        // 协议与权威段/路径段严禁反斜杠（防 https://evil.com\@seedfire.cn 等绕过）
        int queryOrFragmentIndex = findAuthorityOrPathEnd(candidate, 0);
        int backslashIndex = candidate.indexOf('\\');
        if (backslashIndex >= 0 && backslashIndex < queryOrFragmentIndex) {
            return false;
        }

        URI uri;
        try {
            uri = URI.create(candidate);
        } catch (IllegalArgumentException ex) {
            return false;
        }

        var scheme = uri.getScheme();
        if (scheme == null) {
            return false;
        }
        var lowerScheme = scheme.toLowerCase(Locale.ROOT);
        if (!"https".equals(lowerScheme) && !"http".equals(lowerScheme)) {
            return false;
        }
        if (uri.getRawUserInfo() != null) {
            return false;
        }
        var rawAuthority = uri.getRawAuthority();
        if (rawAuthority == null || rawAuthority.isEmpty() || rawAuthority.indexOf('@') >= 0) {
            return false;
        }

        var host = uri.getHost();
        if (host == null || host.isBlank()) {
            return false;
        }
        var lowerHost = host.toLowerCase(Locale.ROOT);
        if (lowerHost.endsWith(".")) {
            return false;
        }

        if ("http".equals(lowerScheme)) {
            return this.allowLocalhostHttp && isLoopbackHost(lowerHost);
        }
        return isAllowedHost(lowerHost);
    }

    private boolean isAllowedHost(String lowerHost) {
        if (this.allowedHosts.contains(lowerHost)) {
            return true;
        }
        for (String rootDomain : this.allowSubdomainsOf) {
            if (lowerHost.equals(rootDomain) || lowerHost.endsWith("." + rootDomain)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isLoopbackHost(String lowerHost) {
        return "localhost".equals(lowerHost)
                || "127.0.0.1".equals(lowerHost)
                || "[::1]".equals(lowerHost)
                || "::1".equals(lowerHost);
    }

    private static int findAuthorityOrPathEnd(String url, int start) {
        int q = url.indexOf('?', start);
        int f = url.indexOf('#', start);
        if (q < 0) {
            return f < 0 ? url.length() : f;
        }
        return (f < 0 || q < f) ? q : f;
    }

    private static Set<String> normalizeHosts(Set<String> rawHosts, boolean stripLeadingDot) {
        if (rawHosts == null || rawHosts.isEmpty()) {
            return Set.of();
        }
        Set<String> normalized = new LinkedHashSet<>(rawHosts.size());
        for (String rawHost : rawHosts) {
            if (rawHost == null || rawHost.isBlank()) {
                throw new IllegalArgumentException("Host whitelist must not contain null or blank entries");
            }
            var host = rawHost.strip().toLowerCase(Locale.ROOT);
            if (stripLeadingDot && host.startsWith(".")) {
                host = host.substring(1);
            }
            if (host.isEmpty() || host.endsWith(".") || host.contains("..") || containsIllegalHostChar(host)) {
                throw new IllegalArgumentException("Invalid host entry in redirect whitelist: " + rawHost);
            }
            normalized.add(host);
        }
        return Set.copyOf(normalized);
    }

    private static boolean containsIllegalHostChar(String host) {
        for (int i = 0; i < host.length(); i++) {
            char ch = host.charAt(i);
            boolean valid = (ch >= 'a' && ch <= 'z')
                    || (ch >= '0' && ch <= '9')
                    || ch == '-'
                    || ch == '.'
                    || ch == ':'
                    || ch == '['
                    || ch == ']';
            if (!valid) {
                return true;
            }
        }
        return false;
    }
}
