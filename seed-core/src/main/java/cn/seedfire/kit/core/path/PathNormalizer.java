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

    private static final int HASH_HEX_LENGTH = 12;                      // 超长路径防碰撞摘要长度
    private static final int HASH_SUFFIX_LENGTH = 1 + HASH_HEX_LENGTH;  // "#" + 12 位十六进制摘要总长度
    private static final int MAX_EXTENSION_LENGTH = 10;                 // 合法静态资源扩展名最大长度

    private static final Pattern PURE_DIGITS = Pattern.compile("^\\d+$");                                                              // 纯数字 ID 段
    private static final Pattern UUID_PATTERN = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");                                          // 标准 UUID 段
    private static final Pattern HEX_PATTERN = Pattern.compile("^[0-9a-fA-F]{16,64}$");                                                // 长十六进制摘要/密钥段
    private static final Pattern ULID_PATTERN = Pattern.compile("^[0-9A-HJKMNP-TV-Z]{26}$");                                           // 26 位 ULID 段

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
     * @return 归并且长度受控的路径
     */
    public static String normalize(String rawPath, boolean treatAsStaticAsset, int maxLength) {
        var cleanedPath = cleanSlashes(rawPath);
        if ("/".equals(cleanedPath)) {
            return boundLength("/", maxLength);
        }

        // 静态资源优先按目录 + 扩展名折叠
        if (treatAsStaticAsset) {
            var collapsedStaticPath = collapseStaticPath(cleanedPath);
            if (collapsedStaticPath != null) {
                return boundLength(collapsedStaticPath, maxLength);
            }
        }

        // 常规接口路径逐段执行启发式占位符归并
        String[] segments = cleanedPath.substring(1).split("/");
        var normalizedBuilder = new StringBuilder(cleanedPath.length());
        for (String segment : segments) {
            normalizedBuilder.append('/').append(normalizeSegment(segment));
        }
        return boundLength(normalizedBuilder.toString(), maxLength);
    }

    /** 合并连续的 {@code //}，补齐前导 {@code /}，并去掉非根路径末尾的 {@code /}。 */
    public static String cleanSlashes(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) {
            return "/";
        }
        var trimmedPath = rawPath.trim();
        var cleanedBuilder = new StringBuilder(trimmedPath.length() + 1);
        if (trimmedPath.charAt(0) != '/') {
            cleanedBuilder.append('/');
        }

        boolean previousWasSlash = false;
        for (int i = 0; i < trimmedPath.length(); i++) {
            char ch = trimmedPath.charAt(i);
            if (ch == '/') {
                if (!previousWasSlash) {
                    cleanedBuilder.append(ch);
                    previousWasSlash = true;
                }
            } else {
                cleanedBuilder.append(ch);
                previousWasSlash = false;
            }
        }

        int resultLength = cleanedBuilder.length();
        if (resultLength > 1 && cleanedBuilder.charAt(resultLength - 1) == '/') {
            cleanedBuilder.setLength(resultLength - 1);
        }
        return cleanedBuilder.toString();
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

    /** 提取路径末尾文件扩展名（纯小写字母与数字，长度 {@code <= 10}），无有效扩展名时返回 {@code null}。 */
    public static String extractExtension(String rawPath) {
        if (rawPath == null || rawPath.isEmpty()) {
            return null;
        }
        int lastSlash = rawPath.lastIndexOf('/');
        int lastDot = rawPath.lastIndexOf('.');
        if (lastDot <= lastSlash || lastDot >= rawPath.length() - 1) {
            return null;
        }
        var extension = rawPath.substring(lastDot + 1).toLowerCase(Locale.ROOT);
        if (extension.length() > MAX_EXTENSION_LENGTH) {
            return null;
        }
        for (int i = 0; i < extension.length(); i++) {
            char ch = extension.charAt(i);
            if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9'))) {
                return null;
            }
        }
        return extension;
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
        var extension = extractExtension(cleanedPath);
        if (extension == null) {
            return null;
        }
        return cleanedPath.substring(0, lastSlash) + "/*." + extension;
    }

    /** 将归并后的路径转为安全键片段（替换冒号与空白字符，默认上限 128 字符）。 */
    public static String toSafeKey(String normalizedPath) {
        return toSafeKey(normalizedPath, DEFAULT_MAX_KEY_LENGTH);
    }

    /** 将归并后的路径转为安全键片段（替换冒号与空白字符，严格保证输出长度 {@code <= maxLength}）。 */
    public static String toSafeKey(String normalizedPath, int maxLength) {
        var basePath = (normalizedPath == null || normalizedPath.isBlank()) ? "/" : normalizedPath.trim();
        var sanitizedKey = basePath
                .replace(':', '_')
                .replace(' ', '_')
                .replace('\r', '_')
                .replace('\n', '_')
                .replace('\t', '_');
        return boundLength(sanitizedKey, maxLength);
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
        int prefixLength = maxLength - HASH_SUFFIX_LENGTH;
        return value.substring(0, prefixLength) + "#" + sha256ShortHex(value, HASH_HEX_LENGTH);
    }

    private static boolean containsDigit(String text) {
        for (int i = 0; i < text.length(); i++) {
            char ch = text.charAt(i);
            if (ch >= '0' && ch <= '9') {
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
        int length = segment.length();
        if (length < 20) {
            return false;
        }
        boolean hasLetter = false;
        int digitCount = 0;
        int hyphenCount = 0;
        for (int i = 0; i < length; i++) {
            char ch = segment.charAt(i);
            if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
                hasLetter = true;
            } else if (ch >= '0' && ch <= '9') {
                digitCount++;
            } else if (ch == '-') {
                hyphenCount++;
            } else if (ch != '_') {
                return false;
            }
        }
        if (!hasLetter || hyphenCount > 1) {
            return false;
        }
        return digitCount >= 4 || (digitCount >= 3 && (digitCount * 100 / length) >= 15);
    }

    private static String sha256ShortHex(String input, int hexLength) {
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            var fullHex = HexFormat.of().formatHex(hashBytes);
            return fullHex.substring(0, Math.min(hexLength, fullHex.length()));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("JDK missing SHA-256", ex);
        }
    }
}
