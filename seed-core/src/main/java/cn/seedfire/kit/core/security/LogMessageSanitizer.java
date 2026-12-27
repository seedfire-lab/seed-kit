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

    private static final int TRUNCATE_LOOKAHEAD_BYTES = 512;    // 预截断预留窗口，防止横跨截断边界的敏感串漏脱敏

    private static final Pattern AUTH_HEADER_SCHEME_PATTERN = Pattern.compile(
            "(?i)(?<![A-Za-z0-9_])(authorization\\s*[=:]\\s*(?:Bearer|Basic)\\s+)([A-Za-z0-9\\-._~+/]+=*)");    // Authorization 头中的 Bearer/Basic 凭据
    private static final Pattern STANDALONE_AUTH_SCHEME_PATTERN = Pattern.compile(
            "\\b(Bearer|Basic)\\s+([A-Za-z0-9\\-._~+/]+=*)");                                                     // 独立出现的 Bearer/Basic 凭据
    private static final Pattern JWT_PATTERN = Pattern.compile(
            "(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"); // 裸 JWT（三段 Base64URL）
    private static final Pattern CN_MOBILE_PATTERN = Pattern.compile(
            "(?<![0-9A-Za-z])((?:\\+86)?1[3-9]\\d)\\d{4}(\\d{4})(?![0-9A-Za-z])");                                 // 中国大陆 11 位手机号（兼容 +86）
    private static final Pattern CN_ID_CARD_PATTERN = Pattern.compile(
            "(?<![0-9A-Za-z])([1-9]\\d{5})(?:19|20)\\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\\d|3[01])(\\d{3}[\\dXx])(?![0-9A-Za-z])"); // 中国大陆 18 位身份证号

    private static final LogMessageSanitizer DEFAULT_INSTANCE = builder().build();

    private final SensitiveDataSanitizer structuredSanitizer;    // 复用的 JSON 结构化脱敏器
    private final String mask;                                   // 脱敏替换掩码
    private final String quotedMask;                             // 正则替换转义后的掩码
    private final String[] sensitiveKeyArray;                    // 敏感键数组（热路径快速扫描）
    private final Pattern kvPattern;                             // 纯文本 key=value / key: value 脱敏正则
    private final int maxMessageBytes;                           // 日志正文最大 UTF-8 字节数
    private final int maxStackTraceBytes;                        // 异常堆栈最大 UTF-8 字节数
    private final boolean maskPhoneNumbers;                      // 是否启用手机号脱敏
    private final boolean maskIdCards;                           // 是否启用身份证号脱敏
    private final boolean maskAuthTokens;                        // 是否启用认证令牌脱敏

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
        this.kvPattern = compileKvPattern(keys, this.mask);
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
        return sanitizeAndTruncateUtf8(message, this.maxMessageBytes);
    }

    /**
     * 对异常堆栈执行脱敏与 UTF-8 安全截断（上限 {@link #maxStackTraceBytes()}，默认 4KB）。
     *
     * @param stackTrace 原始堆栈文本（{@code null} 返回 {@code null}）
     * @return 脱敏且长度受控的堆栈文本
     */
    public String sanitizeStackTrace(String stackTrace) {
        return sanitizeAndTruncateUtf8(stackTrace, this.maxStackTraceBytes);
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
        int preTruncateLimit = maxBytes <= Integer.MAX_VALUE - TRUNCATE_LOOKAHEAD_BYTES
                ? maxBytes + TRUNCATE_LOOKAHEAD_BYTES
                : Integer.MAX_VALUE;
        var boundedText = truncateIfExceedsUtf8(text, preTruncateLimit);
        var sanitizedText = sanitize(boundedText);
        return truncateIfExceedsUtf8(sanitizedText, maxBytes);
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
        var features = scanTextFeatures(text);
        String sanitized = text;

        // 1. JSON 键值对委托给 SensitiveDataSanitizer（仅当同时包含引号与冒号时触发）
        if (features.hasDoubleQuote() && features.hasColon() && this.sensitiveKeyArray.length > 0) {
            sanitized = this.structuredSanitizer.sanitizeJsonText(sanitized);
        }

        // 2. Bearer / Basic 凭据与裸 JWT（优先于纯文本 KV，避免 Authorization: Bearer xxx 漏掉空格后的 token）
        if (this.maskAuthTokens) {
            sanitized = maskAuthCredentials(sanitized, features.hasColon() || features.hasEquals());
        }

        // 3. 纯文本 key=value / key: value 敏感字段（先做词边界 + 分隔符预判，避免无用正则）
        if (this.kvPattern != null && (features.hasEquals() || features.hasColon()) && containsSensitiveKvHint(sanitized)) {
            sanitized = this.kvPattern.matcher(sanitized).replaceAll("$1$2" + this.quotedMask);
        }

        // 4. 身份证号与手机号（先身份证后手机号，避免局部误匹配）
        if (features.maxDigitRun() >= 11) {
            if (this.maskIdCards && features.maxDigitRun() >= 17) {
                sanitized = CN_ID_CARD_PATTERN.matcher(sanitized).replaceAll("$1********$2");
            }
            if (this.maskPhoneNumbers) {
                sanitized = CN_MOBILE_PATTERN.matcher(sanitized).replaceAll("$1****$2");
            }
        }

        return sanitized;
    }

    /** 返回复用的结构化脱敏器。 */
    public SensitiveDataSanitizer structuredSanitizer() {
        return this.structuredSanitizer;
    }

    /** 返回单条日志正文最大 UTF-8 字节数。 */
    public int maxMessageBytes() {
        return this.maxMessageBytes;
    }

    /** 返回异常堆栈最大 UTF-8 字节数。 */
    public int maxStackTraceBytes() {
        return this.maxStackTraceBytes;
    }

    /** 返回是否启用手机号脱敏。 */
    public boolean maskPhoneNumbers() {
        return this.maskPhoneNumbers;
    }

    /** 返回是否启用身份证号脱敏。 */
    public boolean maskIdCards() {
        return this.maskIdCards;
    }

    /** 返回是否启用认证令牌脱敏。 */
    public boolean maskAuthTokens() {
        return this.maskAuthTokens;
    }

    // ---------- 内部特征扫描与脱敏辅助 ----------

    private String maskAuthCredentials(String text, boolean hasSeparator) {
        String result = text;
        if (hasSeparator && containsAuthHeaderSchemeHint(result)) {
            result = AUTH_HEADER_SCHEME_PATTERN.matcher(result).replaceAll("$1" + this.quotedMask);
        }
        if (containsStandaloneAuthSchemeHint(result)) {
            result = maskStandaloneAuthSchemes(result);
        }
        if (result.indexOf("eyJ") >= 0) {
            result = JWT_PATTERN.matcher(result).replaceAll(this.quotedMask);
        }
        return result;
    }

    private String maskStandaloneAuthSchemes(String text) {
        var matcher = STANDALONE_AUTH_SCHEME_PATTERN.matcher(text);
        StringBuilder sanitizedBuilder = null;
        while (matcher.find()) {
            var token = matcher.group(2);
            if (!looksLikeCredential(token)) {
                continue;
            }
            if (sanitizedBuilder == null) {
                sanitizedBuilder = new StringBuilder(text.length());
            }
            matcher.appendReplacement(sanitizedBuilder, matcher.group(1) + " " + this.quotedMask);
        }
        if (sanitizedBuilder == null) {
            return text;
        }
        matcher.appendTail(sanitizedBuilder);
        return sanitizedBuilder.toString();
    }

    private boolean containsSensitiveKvHint(String text) {
        for (String key : this.sensitiveKeyArray) {
            if (containsBoundedKvKey(text, key)) {
                return true;
            }
        }
        return false;
    }

    private static Pattern compileKvPattern(Set<String> keys, String mask) {
        if (keys.isEmpty()) {
            return null;
        }
        var alternation = keys.stream()
                .map(Pattern::quote)
                .collect(Collectors.joining("|"));
        // 支持 key=value、key: value 及单引号/双引号包裹值；若值已是脱敏后的 "Bearer ***" / "Basic ***" 则保留可读性
        return Pattern.compile(
                "(?i)(?<![A-Za-z0-9_])((?:" + alternation + "))(\\s*[=:]\\s*)(?!(?:Bearer|Basic)\\s+"
                        + Pattern.quote(mask) + ")(?:'[^']*'|\"[^\"]*\"|[^\\s,;}\\]&\"'<>]+)");
    }

    private static TextFeatures scanTextFeatures(String text) {
        boolean hasDoubleQuote = false;
        boolean hasColon = false;
        boolean hasEquals = false;
        int currentDigits = 0;
        int maxDigitRun = 0;

        for (int i = 0; i < text.length(); i++) {
            char ch = text.charAt(i);
            if (ch >= '0' && ch <= '9') {
                currentDigits++;
                if (currentDigits > maxDigitRun) {
                    maxDigitRun = currentDigits;
                }
            } else {
                currentDigits = 0;
                if (ch == '"') {
                    hasDoubleQuote = true;
                } else if (ch == ':') {
                    hasColon = true;
                } else if (ch == '=') {
                    hasEquals = true;
                }
            }
        }
        return new TextFeatures(hasDoubleQuote, hasColon, hasEquals, maxDigitRun);
    }

    /**
     * 判断独立 {@code Bearer} / {@code Basic} 后的词元是否具备凭据特征，避免误伤普通英文日志
     * （如 {@code Bearer token expired}、{@code Basic Authentication required}）。
     */
    private static boolean looksLikeCredential(String token) {
        int length = token.length();
        if (length >= 16) {
            return true;
        }
        boolean hasLower = false;
        boolean hasInternalUpper = false;
        for (int i = 0; i < length; i++) {
            char ch = token.charAt(i);
            if ((ch >= '0' && ch <= '9')
                    || ch == '-' || ch == '.' || ch == '_' || ch == '~' || ch == '+' || ch == '/' || ch == '=') {
                return true;
            }
            if (ch >= 'a' && ch <= 'z') {
                hasLower = true;
            } else if (ch >= 'A' && ch <= 'Z' && i > 0) {
                hasInternalUpper = true;
            }
        }
        return hasLower && hasInternalUpper;
    }

    private static String truncateIfExceedsUtf8(String text, int maxBytes) {
        // ASCII 最快路径：字符数 * 3 <= maxBytes 时 UTF-8 字节数必然不超过 maxBytes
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

    /** 零分配词边界敏感键预判：要求键名前无单词字符，且键名后跳过空白紧跟 {@code =} 或 {@code :}。 */
    private static boolean containsBoundedKvKey(String text, String lowerKey) {
        int keyLength = lowerKey.length();
        int textLength = text.length();
        int searchLimit = textLength - keyLength - 1;
        if (searchLimit < 0) {
            return false;
        }
        char firstChar = lowerKey.charAt(0);
        for (int i = 0; i <= searchLimit; i++) {
            if (toLowerAscii(text.charAt(i)) != firstChar) {
                continue;
            }
            if (i > 0 && isKeyWordChar(text.charAt(i - 1))) {
                continue;
            }
            if (!matchesAsciiIgnoreCase(text, i, lowerKey)) {
                continue;
            }
            int nextIndex = i + keyLength;
            while (nextIndex < textLength && Character.isWhitespace(text.charAt(nextIndex))) {
                nextIndex++;
            }
            if (nextIndex < textLength) {
                char separator = text.charAt(nextIndex);
                if (separator == '=' || separator == ':') {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isKeyWordChar(char ch) {
        return (ch >= '0' && ch <= '9')
                || (ch >= 'a' && ch <= 'z')
                || (ch >= 'A' && ch <= 'Z')
                || ch == '_';
    }

    /** 零分配 ASCII 忽略大小写子串检查（用于热路径快速过滤）。 */
    private static boolean containsIgnoreCase(String text, String lowerNeedle) {
        int searchLimit = text.length() - lowerNeedle.length();
        if (searchLimit < 0) {
            return false;
        }
        char firstChar = lowerNeedle.charAt(0);
        for (int i = 0; i <= searchLimit; i++) {
            if (toLowerAscii(text.charAt(i)) == firstChar && matchesAsciiIgnoreCase(text, i, lowerNeedle)) {
                return true;
            }
        }
        return false;
    }

    private static boolean matchesAsciiIgnoreCase(String text, int offset, String lowerNeedle) {
        for (int j = 1; j < lowerNeedle.length(); j++) {
            if (toLowerAscii(text.charAt(offset + j)) != lowerNeedle.charAt(j)) {
                return false;
            }
        }
        return true;
    }

    private static char toLowerAscii(char ch) {
        return (ch >= 'A' && ch <= 'Z') ? (char) (ch + 32) : ch;
    }

    /** {@link LogMessageSanitizer} 构建器。 */
    public static final class Builder {

        private SensitiveDataSanitizer structuredSanitizer = SensitiveDataSanitizer.defaults();    // 复用的结构化脱敏器
        private int maxMessageBytes = DEFAULT_MAX_MESSAGE_BYTES;                                   // 日志正文最大 UTF-8 字节数
        private int maxStackTraceBytes = DEFAULT_MAX_STACK_TRACE_BYTES;                            // 异常堆栈最大 UTF-8 字节数
        private boolean maskPhoneNumbers = true;                                                   // 是否脱敏手机号
        private boolean maskIdCards = true;                                                        // 是否脱敏身份证号
        private boolean maskAuthTokens = true;                                                     // 是否脱敏认证令牌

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

        /** 构建不可变的 {@link LogMessageSanitizer} 实例。 */
        public LogMessageSanitizer build() {
            return new LogMessageSanitizer(
                    this.structuredSanitizer,
                    this.maxMessageBytes,
                    this.maxStackTraceBytes,
                    this.maskPhoneNumbers,
                    this.maskIdCards,
                    this.maskAuthTokens);
        }
    }

    private record TextFeatures(
            boolean hasDoubleQuote,    // 是否包含双引号（JSON 预判）
            boolean hasColon,          // 是否包含冒号（JSON/Header/KV 预判）
            boolean hasEquals,         // 是否包含等号（KV/Header 预判）
            int maxDigitRun            // 最长连续数字位数（手机号/身份证预判）
    ) {
    }
}
