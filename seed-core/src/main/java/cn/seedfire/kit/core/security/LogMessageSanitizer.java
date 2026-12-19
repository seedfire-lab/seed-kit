package cn.seedfire.kit.core.security;

import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import cn.seedfire.kit.core.text.TextTruncators;

/**
 * 日志正文与异常堆栈脱敏器（不可变、线程安全、纯 JDK 零依赖）。
 *
 * <p>在复用 {@link SensitiveDataSanitizer}（JSON 键值脱敏）与 {@link TextTruncators}（UTF-8 安全截断）基础上，
 * 为纯文本日志补充轻量正则兜底，覆盖常见敏感信息：
 * <ul>
 *   <li>JSON 内嵌敏感字段（委托 {@link SensitiveDataSanitizer} 处理）；</li>
 *   <li>{@code Authorization} 头中的 {@code Bearer}/{@code Basic} 凭据、独立凭据形态的 {@code Bearer}/{@code Basic} 令牌及裸 JWT（{@code eyJ...}）；</li>
 *   <li>纯文本 {@code key=value} / {@code key: value} 形式的敏感字段（沿用 {@link SensitiveDataSanitizer#sensitiveKeys()}）；</li>
 *   <li>中国大陆 11 位手机号（兼容 {@code +86} 前缀，如 {@code 138****5678} / {@code +86138****5678}）与 18 位身份证号（隐藏出生日期 8 位）。</li>
 * </ul>
 *
 * <p><b>热路径优化</b>：执行正则前先通过零分配特征扫描与词边界预判；普通无敏感特征日志直接原样返回，零正则开销。
 */
public final class LogMessageSanitizer {

    /** 默认单条日志正文最大 UTF-8 字节数（8KB）。 */
    public static final int DEFAULT_MAX_MESSAGE_BYTES = 8192;

    /** 默认异常堆栈最大 UTF-8 字节数（4KB）。 */
    public static final int DEFAULT_MAX_STACK_TRACE_BYTES = 4096;

    /** 预截断额外预留窗口字节数（512B），防止横跨截断边界的手机号/身份证/裸 JWT 被切半导致漏脱敏。 */
    private static final int TRUNCATE_LOOKAHEAD_BYTES = 512;

    /** 显式 Authorization 头中的 Bearer / Basic 凭据（忽略大小写，无条件脱敏）。 */
    private static final Pattern AUTH_HEADER_SCHEME_PATTERN = Pattern.compile(
            "(?i)(?<![A-Za-z0-9_])(authorization\\s*[=:]\\s*(?:Bearer|Basic)\\s+)([A-Za-z0-9\\-._~+/]+=*)");

    /** 独立出现的 Bearer / Basic 凭据（大小写敏感，结合凭据形态判定避免误伤普通英文日志）。 */
    private static final Pattern STANDALONE_AUTH_SCHEME_PATTERN = Pattern.compile(
            "\\b(Bearer|Basic)\\s+([A-Za-z0-9\\-._~+/]+=*)");

    /** 裸 JWT（三段式 Base64URL，头部以 {@code eyJ} 开头）。 */
    private static final Pattern JWT_PATTERN = Pattern.compile(
            "(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])");

    /** 中国大陆 11 位手机号（兼容可选 {@code +86} E.164 前缀，避免命中更长数字串或字母数字混合 ID）。 */
    private static final Pattern CN_MOBILE_PATTERN = Pattern.compile(
            "(?<![0-9A-Za-z])((?:\\+86)?1[3-9]\\d)\\d{4}(\\d{4})(?![0-9A-Za-z])");

    /** 中国大陆 18 位居民身份证号（隐藏中间 8 位出生日期）。 */
    private static final Pattern CN_ID_CARD_PATTERN = Pattern.compile(
            "(?<![0-9A-Za-z])([1-9]\\d{5})(?:19|20)\\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\\d|3[01])(\\d{3}[\\dXx])(?![0-9A-Za-z])");

    private static final LogMessageSanitizer DEFAULT_INSTANCE = builder().build();

    private final SensitiveDataSanitizer structuredSanitizer;
    private final String mask;
    private final String quotedMask;
    private final String[] sensitiveKeyArray;
    private final Pattern kvPattern;
    private final int maxMessageBytes;
    private final int maxStackTraceBytes;
    private final boolean maskPhoneNumbers;
    private final boolean maskIdCards;
    private final boolean maskAuthTokens;

    private LogMessageSanitizer(SensitiveDataSanitizer structuredSanitizer,
                                int maxMessageBytes,
                                int maxStackTraceBytes,
                                boolean maskPhoneNumbers,
                                boolean maskIdCards,
                                boolean maskAuthTokens) {
        this.structuredSanitizer = structuredSanitizer;
        this.mask = structuredSanitizer.mask();
        this.quotedMask = Matcher.quoteReplacement(this.mask);
        Set<String> keys = structuredSanitizer.sensitiveKeys();
        this.sensitiveKeyArray = keys.toArray(String[]::new);
        if (keys.isEmpty()) {
            this.kvPattern = null;
        } else {
            String alternation = keys.stream()
                    .map(Pattern::quote)
                    .collect(Collectors.joining("|"));
            // 支持 key=value、key: value 及单引号/双引号包裹值；若值已是脱敏后的 "Bearer ***" / "Basic ***" 则保留可读性
            this.kvPattern = Pattern.compile(
                    "(?i)(?<![A-Za-z0-9_])((?:" + alternation + "))(\\s*[=:]\\s*)(?!(?:Bearer|Basic)\\s+"
                            + Pattern.quote(this.mask) + ")(?:'[^']*'|\"[^\"]*\"|[^\\s,;}\\]&\"'<>]+)");
        }
        this.maxMessageBytes = maxMessageBytes;
        this.maxStackTraceBytes = maxStackTraceBytes;
        this.maskPhoneNumbers = maskPhoneNumbers;
        this.maskIdCards = maskIdCards;
        this.maskAuthTokens = maskAuthTokens;
    }

    /** 返回默认共享实例（复用 {@link SensitiveDataSanitizer#defaults()}，正文 8KB、堆栈 4KB 上限）。 */
    public static LogMessageSanitizer defaults() {
        return DEFAULT_INSTANCE;
    }

    /** 创建自定义构建器。 */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * 对日志正文执行脱敏与 UTF-8 安全截断（上限 {@link #maxMessageBytes()}）。
     *
     * @param message 原始日志正文（{@code null} 返回 {@code null}）
     * @return 脱敏且长度受控的日志正文
     */
    public String sanitizeMessage(String message) {
        return sanitizeAndTruncateUtf8(message, maxMessageBytes);
    }

    /**
     * 对异常堆栈执行脱敏与 UTF-8 安全截断（上限 {@link #maxStackTraceBytes()}，默认 4KB）。
     *
     * @param stackTrace 原始堆栈文本（{@code null} 返回 {@code null}）
     * @return 脱敏且长度受控的堆栈文本
     */
    public String sanitizeStackTrace(String stackTrace) {
        return sanitizeAndTruncateUtf8(stackTrace, maxStackTraceBytes);
    }

    /**
     * 先做带安全预留窗口的超长 UTF-8 预截断再执行脱敏，最终确保输出严格不超过 {@code maxBytes} 字节。
     *
     * @param text     原始文本（{@code null} 返回 {@code null}）
     * @param maxBytes 最大 UTF-8 字节数（须 {@code > 0}）
     * @return 脱敏且不超过 {@code maxBytes} 的文本
     */
    public String sanitizeAndTruncateUtf8(String text, int maxBytes) {
        if (maxBytes <= 0) {
            throw new IllegalArgumentException("maxBytes must be positive: " + maxBytes);
        }
        if (text == null || text.isEmpty()) {
            return text;
        }
        int preLimit = maxBytes <= Integer.MAX_VALUE - TRUNCATE_LOOKAHEAD_BYTES
                ? maxBytes + TRUNCATE_LOOKAHEAD_BYTES
                : Integer.MAX_VALUE;
        String bounded = truncateIfExceedsUtf8(text, preLimit);
        String sanitized = sanitize(bounded);
        return truncateIfExceedsUtf8(sanitized, maxBytes);
    }

    /**
     * 对任意文本执行敏感信息脱敏（不做长度截断）。
     *
     * <p>热路径通过单趟字符扫描与词边界预判特征，无任何敏感特征时直接原样返回，零正则与字符串分配。
     *
     * @param text 原始文本（{@code null} 返回 {@code null}）
     * @return 脱敏后的文本
     */
    public String sanitize(String text) {
        if (text == null || text.isEmpty()) {
            return text;
        }
        int len = text.length();
        boolean hasDoubleQuote = false;
        boolean hasColon = false;
        boolean hasEquals = false;
        int currentDigits = 0;
        int maxDigitRun = 0;

        for (int i = 0; i < len; i++) {
            char c = text.charAt(i);
            if (c >= '0' && c <= '9') {
                currentDigits++;
                if (currentDigits > maxDigitRun) {
                    maxDigitRun = currentDigits;
                }
            } else {
                currentDigits = 0;
                if (c == '"') {
                    hasDoubleQuote = true;
                } else if (c == ':') {
                    hasColon = true;
                } else if (c == '=') {
                    hasEquals = true;
                }
            }
        }

        String result = text;

        // 1. JSON 键值对委托给 SensitiveDataSanitizer（仅当同时包含引号与冒号时触发）
        if (hasDoubleQuote && hasColon && sensitiveKeyArray.length > 0) {
            result = structuredSanitizer.sanitizeJsonText(result);
        }

        // 2. Bearer / Basic 凭据与裸 JWT（优先于纯文本 KV，避免 Authorization: Bearer xxx 漏掉空格后的 token）
        if (maskAuthTokens) {
            if ((hasColon || hasEquals) && containsAuthHeaderSchemeHint(result)) {
                result = AUTH_HEADER_SCHEME_PATTERN.matcher(result).replaceAll("$1" + quotedMask);
            }
            if (containsStandaloneAuthSchemeHint(result)) {
                result = maskStandaloneAuthSchemes(result);
            }
            if (result.indexOf("eyJ") >= 0) {
                result = JWT_PATTERN.matcher(result).replaceAll(quotedMask);
            }
        }

        // 3. 纯文本 key=value / key: value 敏感字段（先做词边界 + 分隔符预判，避免 disk=/mask= 触发无用正则）
        if (kvPattern != null && (hasEquals || hasColon) && containsSensitiveKvHint(result)) {
            result = kvPattern.matcher(result).replaceAll("$1$2" + quotedMask);
        }

        // 4. 身份证号与手机号（仅当存在至少 11 位连续数字时触发；先身份证后手机号避免局部误匹配）
        if (maxDigitRun >= 11) {
            if (maskIdCards && maxDigitRun >= 17) {
                result = CN_ID_CARD_PATTERN.matcher(result).replaceAll("$1********$2");
            }
            if (maskPhoneNumbers) {
                result = CN_MOBILE_PATTERN.matcher(result).replaceAll("$1****$2");
            }
        }

        return result;
    }

    private String maskStandaloneAuthSchemes(String text) {
        Matcher matcher = STANDALONE_AUTH_SCHEME_PATTERN.matcher(text);
        StringBuilder sb = null;
        while (matcher.find()) {
            String token = matcher.group(2);
            if (!looksLikeCredential(token)) {
                continue;
            }
            if (sb == null) {
                sb = new StringBuilder(text.length());
            }
            matcher.appendReplacement(sb, matcher.group(1) + " " + quotedMask);
        }
        if (sb == null) {
            return text;
        }
        matcher.appendTail(sb);
        return sb.toString();
    }

    /**
     * 判断独立 {@code Bearer} / {@code Basic} 后的词元是否具备凭据特征，避免误伤普通英文日志
     * （如 {@code Bearer token expired}、{@code Basic Authentication required}）。
     */
    private static boolean looksLikeCredential(String token) {
        int len = token.length();
        if (len >= 16) {
            return true;
        }
        boolean hasLower = false;
        boolean hasInternalUpper = false;
        for (int i = 0; i < len; i++) {
            char c = token.charAt(i);
            if ((c >= '0' && c <= '9')
                    || c == '-' || c == '.' || c == '_' || c == '~' || c == '+' || c == '/' || c == '=') {
                return true;
            }
            if (c >= 'a' && c <= 'z') {
                hasLower = true;
            } else if (c >= 'A' && c <= 'Z' && i > 0) {
                hasInternalUpper = true;
            }
        }
        return hasLower && hasInternalUpper;
    }

    private static String truncateIfExceedsUtf8(String text, int maxBytes) {
        // ASCII 最快路径：字符数 * 3 <= maxBytes 时 UTF-8 字节数必然不超过 maxBytes（BMP 字符最多 3 字节；含增补字符时 2 char = 4 byte，仍 <= 2*3=6）
        if (text.length() <= maxBytes / 3) {
            return text;
        }
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        if (bytes.length <= maxBytes) {
            return text;
        }
        return TextTruncators.truncateUtf8(bytes, maxBytes);
    }

    private static boolean containsAuthHeaderSchemeHint(String text) {
        return containsIgnoreCase(text, "authorization")
                && (containsIgnoreCase(text, "bearer") || containsIgnoreCase(text, "basic"));
    }

    private static boolean containsStandaloneAuthSchemeHint(String text) {
        return text.contains("Bearer ")
                || text.contains("Basic ")
                || text.contains("Bearer\t")
                || text.contains("Basic\t");
    }

    private boolean containsSensitiveKvHint(String text) {
        for (String key : sensitiveKeyArray) {
            if (containsBoundedKvKey(text, key)) {
                return true;
            }
        }
        return false;
    }

    /** 零分配词边界敏感键预判：要求键名前无单词字符，且键名后跳过空白紧跟 {@code =} 或 {@code :}。 */
    private static boolean containsBoundedKvKey(String text, String lowerKey) {
        int keyLen = lowerKey.length();
        int textLen = text.length();
        int limit = textLen - keyLen - 1;
        if (limit < 0) {
            return false;
        }
        char first = lowerKey.charAt(0);
        for (int i = 0; i <= limit; i++) {
            if (toLowerAscii(text.charAt(i)) != first) {
                continue;
            }
            if (i > 0 && isKeyWordChar(text.charAt(i - 1))) {
                continue;
            }
            boolean matched = true;
            for (int j = 1; j < keyLen; j++) {
                if (toLowerAscii(text.charAt(i + j)) != lowerKey.charAt(j)) {
                    matched = false;
                    break;
                }
            }
            if (!matched) {
                continue;
            }
            int next = i + keyLen;
            while (next < textLen && Character.isWhitespace(text.charAt(next))) {
                next++;
            }
            if (next < textLen) {
                char sep = text.charAt(next);
                if (sep == '=' || sep == ':') {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isKeyWordChar(char c) {
        return (c >= '0' && c <= '9')
                || (c >= 'a' && c <= 'z')
                || (c >= 'A' && c <= 'Z')
                || c == '_';
    }

    /** 零分配 ASCII 忽略大小写子串检查（用于热路径快速过滤）。 */
    private static boolean containsIgnoreCase(String text, String lowerNeedle) {
        int needleLen = lowerNeedle.length();
        int limit = text.length() - needleLen;
        if (limit < 0) {
            return false;
        }
        char first = lowerNeedle.charAt(0);
        for (int i = 0; i <= limit; i++) {
            if (toLowerAscii(text.charAt(i)) != first) {
                continue;
            }
            boolean matched = true;
            for (int j = 1; j < needleLen; j++) {
                if (toLowerAscii(text.charAt(i + j)) != lowerNeedle.charAt(j)) {
                    matched = false;
                    break;
                }
            }
            if (matched) {
                return true;
            }
        }
        return false;
    }

    private static char toLowerAscii(char c) {
        return (c >= 'A' && c <= 'Z') ? (char) (c + 32) : c;
    }

    public SensitiveDataSanitizer structuredSanitizer() {
        return structuredSanitizer;
    }

    public int maxMessageBytes() {
        return maxMessageBytes;
    }

    public int maxStackTraceBytes() {
        return maxStackTraceBytes;
    }

    public boolean maskPhoneNumbers() {
        return maskPhoneNumbers;
    }

    public boolean maskIdCards() {
        return maskIdCards;
    }

    public boolean maskAuthTokens() {
        return maskAuthTokens;
    }

    /** {@link LogMessageSanitizer} 构建器。 */
    public static final class Builder {

        private SensitiveDataSanitizer structuredSanitizer = SensitiveDataSanitizer.defaults();
        private int maxMessageBytes = DEFAULT_MAX_MESSAGE_BYTES;
        private int maxStackTraceBytes = DEFAULT_MAX_STACK_TRACE_BYTES;
        private boolean maskPhoneNumbers = true;
        private boolean maskIdCards = true;
        private boolean maskAuthTokens = true;

        private Builder() {
        }

        /** 指定复用的结构化脱敏器（其敏感键集合与掩码会同步用于纯文本键值脱敏）。 */
        public Builder structuredSanitizer(SensitiveDataSanitizer structuredSanitizer) {
            this.structuredSanitizer = Objects.requireNonNull(
                    structuredSanitizer, "structuredSanitizer must not be null");
            return this;
        }

        /** 设置单条日志正文最大 UTF-8 字节数（须 {@code > 0}，默认 8KB）。 */
        public Builder maxMessageBytes(int maxMessageBytes) {
            if (maxMessageBytes <= 0) {
                throw new IllegalArgumentException("maxMessageBytes must be positive: " + maxMessageBytes);
            }
            this.maxMessageBytes = maxMessageBytes;
            return this;
        }

        /** 设置异常堆栈最大 UTF-8 字节数（须 {@code > 0}，默认 4KB）。 */
        public Builder maxStackTraceBytes(int maxStackTraceBytes) {
            if (maxStackTraceBytes <= 0) {
                throw new IllegalArgumentException("maxStackTraceBytes must be positive: " + maxStackTraceBytes);
            }
            this.maxStackTraceBytes = maxStackTraceBytes;
            return this;
        }

        /** 是否启用中国大陆手机号脱敏（默认开启）。 */
        public Builder maskPhoneNumbers(boolean maskPhoneNumbers) {
            this.maskPhoneNumbers = maskPhoneNumbers;
            return this;
        }

        /** 是否启用中国大陆 18 位身份证号脱敏（默认开启）。 */
        public Builder maskIdCards(boolean maskIdCards) {
            this.maskIdCards = maskIdCards;
            return this;
        }

        /** 是否启用 Bearer / Basic 认证头与裸 JWT 脱敏（默认开启）。 */
        public Builder maskAuthTokens(boolean maskAuthTokens) {
            this.maskAuthTokens = maskAuthTokens;
            return this;
        }

        public LogMessageSanitizer build() {
            return new LogMessageSanitizer(
                    structuredSanitizer,
                    maxMessageBytes,
                    maxStackTraceBytes,
                    maskPhoneNumbers,
                    maskIdCards,
                    maskAuthTokens);
        }
    }
}
