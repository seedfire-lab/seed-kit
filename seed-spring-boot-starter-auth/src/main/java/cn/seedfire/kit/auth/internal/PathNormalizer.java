package cn.seedfire.kit.auth.internal;

import java.util.List;
import java.util.Locale;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.util.AntPathMatcher;

import cn.seedfire.kit.core.api.SeedApiException;

/**
 * Servlet 请求路径归一化与路径穿越/矩阵参数绕过拦截工具。
 *
 * <p>基于 {@code request.getServletPath()}（自动剥离 {@code contextPath}）执行归一化，
 * 同时对原始 {@code requestURI} 与 {@code servletPath} 严查 {@code ..}、{@code %2f}、{@code %5c}、
 * {@code ;} 与控制字符，杜绝 {@code /admin/../public/x} 等信任域绕过。
 *
 * @since 0.5.3
 */
public final class PathNormalizer {

    /** 合法六类后端信任域前缀。 */
    public static final List<String> ALLOWED_DOMAIN_PREFIXES =
            List.of("/public", "/c", "/admin", "/open", "/hook", "/inner");

    private static final AntPathMatcher ANT_PATH_MATCHER = new AntPathMatcher();

    private PathNormalizer() {
    }

    /** 校验并归一化当前请求的后端应用内路径（剥离 {@code contextPath}）。 */
    public static String normalizeAndValidate(HttpServletRequest request) {
        var rawUri = request.getRequestURI();
        var rawServletPath = request.getServletPath();
        var rawPathInfo = request.getPathInfo();

        rejectUnsafeRawPath(rawUri);
        rejectUnsafeRawPath(rawServletPath);
        rejectUnsafeRawPath(rawPathInfo);

        var candidatePath = resolveApplicationPath(request, rawUri, rawServletPath, rawPathInfo);
        var normalized = collapseSlashesAndTrimTrailing(candidatePath);
        rejectDotSegments(normalized);
        return normalized;
    }

    /** 判断归一化后的路径是否精确匹配或位于指定前缀之下（如 {@code /admin} 匹配 {@code /admin} 与 {@code /admin/x}，不误匹配 {@code /admin2}）。 */
    public static boolean matchesPrefix(String normalizedPath, String prefix) {
        if (normalizedPath == null || prefix == null) {
            return false;
        }
        return normalizedPath.equals(prefix) || normalizedPath.startsWith(prefix + "/");
    }

    /** 判断归一化后的路径是否命中六类合法后端信任域前缀之一。 */
    public static boolean matchesAnyAllowedDomainPrefix(String normalizedPath) {
        for (String prefix : ALLOWED_DOMAIN_PREFIXES) {
            if (matchesPrefix(normalizedPath, prefix)) {
                return true;
            }
        }
        return false;
    }

    /** 判断路径是否命中豁免的 Ant 路径模式列表。 */
    public static boolean matchesAnyPattern(String normalizedPath, List<String> patterns) {
        if (normalizedPath == null || patterns == null || patterns.isEmpty()) {
            return false;
        }
        for (String pattern : patterns) {
            if (pattern != null && !pattern.isBlank() && ANT_PATH_MATCHER.match(pattern.strip(), normalizedPath)) {
                return true;
            }
        }
        return false;
    }

    private static String resolveApplicationPath(HttpServletRequest request,
                                                 String rawUri,
                                                 String rawServletPath,
                                                 String rawPathInfo) {
        if (rawServletPath != null && !rawServletPath.isEmpty()) {
            return (rawPathInfo != null && !rawPathInfo.isEmpty())
                    ? rawServletPath + rawPathInfo
                    : rawServletPath;
        }
        if (rawPathInfo != null && !rawPathInfo.isEmpty()) {
            return rawPathInfo;
        }
        if (rawUri == null || rawUri.isEmpty()) {
            return "/";
        }
        var contextPath = request.getContextPath();
        if (contextPath != null && !contextPath.isEmpty() && rawUri.startsWith(contextPath)) {
            var stripped = rawUri.substring(contextPath.length());
            return stripped.isEmpty() ? "/" : stripped;
        }
        return rawUri;
    }

    private static void rejectUnsafeRawPath(String rawPath) {
        if (rawPath == null || rawPath.isEmpty()) {
            return;
        }
        for (int i = 0; i < rawPath.length(); i++) {
            char ch = rawPath.charAt(i);
            if (ch <= 0x1F || ch == 0x7F || ch == ';' || ch == '\\') {
                throw SeedApiException.validation("Malformed or unsafe request path");
            }
        }
        if (rawPath.indexOf('%') >= 0) {
            var lowerPath = rawPath.toLowerCase(Locale.ROOT);
            if (lowerPath.contains("%2f")
                    || lowerPath.contains("%5c")
                    || lowerPath.contains("%2e%2e")
                    || lowerPath.contains(".%2e")
                    || lowerPath.contains("%2e.")
                    || lowerPath.contains("%00")
                    || lowerPath.contains("%3b")) {
                throw SeedApiException.validation("Malformed or unsafe request path");
            }
        }
        rejectDotSegments(rawPath);
    }

    private static void rejectDotSegments(String path) {
        int start = 0;
        int length = path.length();
        while (start <= length) {
            int slashIndex = path.indexOf('/', start);
            int end = (slashIndex < 0) ? length : slashIndex;
            if (end > start) {
                var segment = path.substring(start, end);
                if ("..".equals(segment) || ".".equals(segment) || "%2e".equalsIgnoreCase(segment)) {
                    throw SeedApiException.validation("Malformed or unsafe request path");
                }
            }
            if (slashIndex < 0) {
                break;
            }
            start = slashIndex + 1;
        }
    }

    private static String collapseSlashesAndTrimTrailing(String path) {
        if (path == null || path.isEmpty()) {
            return "/";
        }
        var builder = new StringBuilder(path.length() + 1);
        if (path.charAt(0) != '/') {
            builder.append('/');
        }
        boolean previousWasSlash = false;
        for (int i = 0; i < path.length(); i++) {
            char ch = path.charAt(i);
            if (ch == '/') {
                if (!previousWasSlash) {
                    builder.append('/');
                    previousWasSlash = true;
                }
            } else {
                builder.append(ch);
                previousWasSlash = false;
            }
        }
        int resultLength = builder.length();
        if (resultLength > 1 && builder.charAt(resultLength - 1) == '/') {
            builder.setLength(resultLength - 1);
        }
        return builder.toString();
    }
}
