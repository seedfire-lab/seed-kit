package cn.seedfire.kit.core.path;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * 请求路径归并工具，用于日志聚合（{@code normalizedPath}）、指标收敛与限流键生成，防止高基数路径导致存储或指标爆炸。
 *
 * <p>核心规则：
 * <ul>
 *   <li>合并连续斜杠并去掉非根路径尾斜杠（防路径限流绕过）；</li>
 *   <li>逐段启发式归并：纯数字归为 {@code {id}}、UUID 归为 {@code {uuid}}、长十六进制/ULID/随机串归为 {@code {key}}；</li>
 *   <li>可选静态资源折叠：仅当调用方已明确将该请求判定为静态资源（如 {@code ResourceType.STATIC}）时，
 *       可按目录 + 扩展名折叠（如 {@code /assets/index-D4x8k2.js} 归为 {@code /assets/*.js}），根目录单文件保留原名；</li>
 *   <li>超长路径截断时（当 {@code maxLength >= 14}）拼接 {@code #} + 12 位 SHA-256 摘要，避免前缀相同导致的键碰撞。</li>
 * </ul>
 */
public final class PathNormalizer {

    /** 归并后路径默认最大长度（对齐常见数据库 VARCHAR(255)）。 */
    public static final int DEFAULT_MAX_NORMALIZED_LENGTH = 255;

    /** 转换为安全缓存/限流键片段时的默认最大长度。 */
    public static final int DEFAULT_MAX_KEY_LENGTH = 128;

    private static final int HASH_SUFFIX_LENGTH = 13; // "#" + 12 hex chars

    private static final Pattern PURE_DIGITS = Pattern.compile("^\\d+$");

    private static final Pattern UUID_PATTERN = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");

    private static final Pattern HEX_PATTERN = Pattern.compile("^[0-9a-fA-F]{16,64}$");

    private static final Pattern ULID_PATTERN = Pattern.compile("^[0-9A-HJKMNP-TV-Z]{26}$");

    private PathNormalizer() {
    }

    /** 按默认上限（255）对普通接口路径进行启发式段归并（不做静态资源折叠）。 */
    public static String normalize(String rawPath) {
        return normalize(rawPath, false, DEFAULT_MAX_NORMALIZED_LENGTH);
    }

    /** 按指定长度上限对普通接口路径进行启发式段归并（不做静态资源折叠）。 */
    public static String normalize(String rawPath, int maxLength) {
        return normalize(rawPath, false, maxLength);
    }

    /**
     * 规范化请求路径。
     *
     * <p><strong>注意：</strong>{@code treatAsStaticAsset} 仅应在调用方已根据路由/Content-Type/扩展名
     * 将该请求判定为静态资源时传 {@code true}；常规 API 路径（如 {@code /api/v1/report.json}）必须传 {@code false}，
     * 否则会被折叠为 {@code /api/v1/*.json}。
     *
     * @param rawPath            原始路径
     * @param treatAsStaticAsset 是否按静态资源执行目录 + 扩展名折叠
     * @param maxLength          结果最大长度（严格保证输出长度 {@code <= maxLength}）
     */
    public static String normalize(String rawPath, boolean treatAsStaticAsset, int maxLength) {
        String cleaned = cleanSlashes(rawPath);
        if ("/".equals(cleaned)) {
            return boundLength("/", maxLength);
        }
        if (treatAsStaticAsset) {
            String collapsed = collapseStaticPath(cleaned);
            if (collapsed != null) {
                return boundLength(collapsed, maxLength);
            }
        }
        String[] segments = cleaned.substring(1).split("/");
        StringBuilder sb = new StringBuilder(cleaned.length());
        for (String seg : segments) {
            sb.append('/').append(normalizeSegment(seg));
        }
        return boundLength(sb.toString(), maxLength);
    }

    /** 合并连续的 {@code //}，补齐前导 {@code /}，并去掉非根路径末尾的 {@code /}。 */
    public static String cleanSlashes(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) {
            return "/";
        }
        String trimmed = rawPath.trim();
        StringBuilder sb = new StringBuilder(trimmed.length() + 1);
        if (trimmed.charAt(0) != '/') {
            sb.append('/');
        }
        boolean prevSlash = false;
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c == '/') {
                if (!prevSlash) {
                    sb.append(c);
                    prevSlash = true;
                }
            } else {
                sb.append(c);
                prevSlash = false;
            }
        }
        int len = sb.length();
        if (len > 1 && sb.charAt(len - 1) == '/') {
            sb.setLength(len - 1);
        }
        return sb.toString();
    }

    /** 对单个路径段执行启发式归并（已有 {@code {...}} 占位符原样保留）。 */
    public static String normalizeSegment(String segment) {
        if (segment == null || segment.isEmpty()) {
            return "";
        }
        if (segment.startsWith("{") && segment.endsWith("}")) {
            return segment;
        }
        if (PURE_DIGITS.matcher(segment).matches()) {
            return "{id}";
        }
        if (UUID_PATTERN.matcher(segment).matches()) {
            return "{uuid}";
        }
        if (HEX_PATTERN.matcher(segment).matches() && (containsDigit(segment) || segment.length() >= 32)) {
            return "{key}";
        }
        if (ULID_PATTERN.matcher(segment).matches() && containsDigit(segment)) {
            return "{key}";
        }
        if (isLongRandomToken(segment)) {
            return "{key}";
        }
        return segment;
    }

    /**
     * 提取路径末尾文件扩展名（纯小写字母与数字，长度 {@code <= 10}），无有效扩展名时返回 {@code null}。
     */
    public static String extractExtension(String rawPath) {
        if (rawPath == null || rawPath.isEmpty()) {
            return null;
        }
        int lastSlash = rawPath.lastIndexOf('/');
        int lastDot = rawPath.lastIndexOf('.');
        if (lastDot <= lastSlash || lastDot >= rawPath.length() - 1) {
            return null;
        }
        String ext = rawPath.substring(lastDot + 1).toLowerCase(Locale.ROOT);
        if (ext.length() > 10) {
            return null;
        }
        for (int i = 0; i < ext.length(); i++) {
            char c = ext.charAt(i);
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) {
                return null;
            }
        }
        return ext;
    }

    /** 按目录 + 扩展名折叠静态资源路径；根目录单文件（如 {@code /favicon.ico}）保留原名，无扩展名返回 {@code null}。 */
    public static String collapseStaticPath(String cleanedPath) {
        if (cleanedPath == null || cleanedPath.isEmpty()) {
            return null;
        }
        int lastSlash = cleanedPath.lastIndexOf('/');
        if (lastSlash <= 0) {
            return cleanedPath;
        }
        String ext = extractExtension(cleanedPath);
        if (ext == null) {
            return null;
        }
        return cleanedPath.substring(0, lastSlash) + "/*." + ext;
    }

    /** 将归并后的路径转为安全键片段（替换冒号与空白字符，默认上限 128 字符）。 */
    public static String toSafeKey(String normalizedPath) {
        return toSafeKey(normalizedPath, DEFAULT_MAX_KEY_LENGTH);
    }

    /** 将归并后的路径转为安全键片段（替换冒号与空白字符，严格保证输出长度 {@code <= maxLength}）。 */
    public static String toSafeKey(String normalizedPath, int maxLength) {
        String base = (normalizedPath == null || normalizedPath.isBlank()) ? "/" : normalizedPath.trim();
        String sanitized = base
                .replace(':', '_')
                .replace(' ', '_')
                .replace('\r', '_')
                .replace('\n', '_')
                .replace('\t', '_');
        return boundLength(sanitized, maxLength);
    }

    /**
     * 限制字符串最大长度，严格保证返回长度 {@code <= maxLength}（{@code maxLength <= 0} 返回空串）。
     * 当 {@code maxLength >= 14} 且超长时，保留前缀并拼接 {@code #} + 12 位 SHA-256 摘要防碰撞；
     * 当 {@code maxLength < 14} 且超长时直接按 {@code maxLength} 截断。
     */
    public static String boundLength(String value, int maxLength) {
        if (value == null) {
            return null;
        }
        if (maxLength <= 0) {
            return "";
        }
        if (value.length() <= maxLength) {
            return value;
        }
        if (maxLength <= HASH_SUFFIX_LENGTH) {
            return value.substring(0, maxLength);
        }
        int prefixLen = maxLength - HASH_SUFFIX_LENGTH;
        return value.substring(0, prefixLen) + "#" + sha256ShortHex(value, 12);
    }

    private static boolean containsDigit(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= '0' && c <= '9') {
                return true;
            }
        }
        return false;
    }

    /**
     * 判断是否为长度 {@code >= 20} 的随机 ID/Token：需同时含字母和数字、连字符最多 1 个，
     * 数字位数至少 4（或至少 3 位且占比不低于 15%），避免误伤 {@code OAuth2}、{@code Sha256} 等普通接口名。
     */
    private static boolean isLongRandomToken(String segment) {
        int len = segment.length();
        if (len < 20) {
            return false;
        }
        boolean hasLetter = false;
        int digitCount = 0;
        int hyphens = 0;
        for (int i = 0; i < len; i++) {
            char c = segment.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
                hasLetter = true;
            } else if (c >= '0' && c <= '9') {
                digitCount++;
            } else if (c == '-') {
                hyphens++;
            } else if (c != '_') {
                return false;
            }
        }
        if (!hasLetter || hyphens > 1) {
            return false;
        }
        return digitCount >= 4 || (digitCount >= 3 && (digitCount * 100 / len) >= 15);
    }

    private static String sha256ShortHex(String input, int hexLen) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
            String full = HexFormat.of().formatHex(digest);
            return full.substring(0, Math.min(hexLen, full.length()));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("JDK missing SHA-256", ex);
        }
    }
}
