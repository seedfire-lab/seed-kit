package cn.seedfire.kit.core.security;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import cn.seedfire.kit.core.text.TextTruncators;

/**
 * 审计日志与请求摘要敏感字段脱敏器（不可变、线程安全、纯 JDK 零依赖）。
 *
 * <p>面向 Query 字符串、JSON 与 {@code application/x-www-form-urlencoded} 请求体摘要提供快速防泄露兜底，
 * 并结合 {@link TextTruncators} 执行 UTF-8 字节边界与 UTF-16 代理对安全截断。
 *
 * <p><b>安全增强</b>：
 * <ul>
 *   <li>Query 与 Form 键在匹配前会执行 URL 解码与去空白，防止通过 {@code pass%77ord}、{@code password } 等形式绕过；</li>
 *   <li>JSON 字符串脱敏支持值内含转义引号（{@code \"}）及 2KB 截断导致末尾闭合引号缺失的场景，同时覆盖数字与布尔标量值；</li>
 *   <li>当 {@code contentType} 为 {@code null} 或空白且摘要非 JSON 起始符（{@code &#123;} / {@code [}）时，额外执行表单键值兜底脱敏。</li>
 * </ul>
 *
 * <p><b>已知边界</b>：定位为纯 JDK 轻量日志防泄露兜底，不做完整 JSON AST 递归解析；不处理 JSON 嵌套对象/数组整块脱敏或
 * JSON Unicode 转义键名，强合规场景请配合结构化序列化脱敏。
 */
public final class SensitiveDataSanitizer {

    /** 默认 Query 审计最大字符长度。 */
    public static final int DEFAULT_MAX_QUERY_LENGTH = 512;

    /** 默认请求体审计摘要最大字节数（2KB）。 */
    public static final int DEFAULT_MAX_BODY_SNIPPET_BYTES = 2048;

    /** 默认替换掩码。 */
    public static final String DEFAULT_MASK = "***";

    /** 默认中性敏感键集合（小写）。 */
    public static final Set<String> DEFAULT_SENSITIVE_KEYS = Set.of(
            "password", "passwd", "secret", "token",
            "api_key", "apikey", "authorization",
            "access_key", "accesskey", "secret_key", "secretkey",
            "ak", "sk");

    private static final String FORM_URLENCODED_TOKEN = "application/x-www-form-urlencoded";

    private static final SensitiveDataSanitizer DEFAULT_INSTANCE = builder().build();

    private final Set<String> sensitiveKeys;
    private final String mask;
    private final String quotedMask;
    private final int maxQueryLength;
    private final int maxBodySnippetBytes;
    private final Pattern jsonStringPattern;
    private final Pattern jsonScalarPattern;

    private SensitiveDataSanitizer(Set<String> sensitiveKeys,
                                   String mask,
                                   int maxQueryLength,
                                   int maxBodySnippetBytes) {
        this.sensitiveKeys = Collections.unmodifiableSet(sensitiveKeys);
        this.mask = mask;
        this.quotedMask = Matcher.quoteReplacement(mask);
        this.maxQueryLength = maxQueryLength;
        this.maxBodySnippetBytes = maxBodySnippetBytes;
        if (sensitiveKeys.isEmpty()) {
            this.jsonStringPattern = null;
            this.jsonScalarPattern = null;
        } else {
            String alternation = sensitiveKeys.stream()
                    .map(Pattern::quote)
                    .collect(Collectors.joining("|"));
            // 兼容 JSON 字符串内转义字符（\" / \\）及截断在敏感值中间缺失闭合引号（$）的场景
            this.jsonStringPattern = Pattern.compile(
                    "(?i)(\\x22(?:" + alternation + ")\\x22\\s*:\\s*\\x22)((?:\\\\.|[^\\\\\\x22])*)(\\x22|$)");
            // 兼容 JSON 数值与布尔敏感字段（如 {"passcode": 8848}）
            this.jsonScalarPattern = Pattern.compile(
                    "(?i)(\\x22(?:" + alternation + ")\\x22\\s*:\\s*)(-?\\d+(?:\\.\\d+)?(?:[eE][+-]?\\d+)?|true|false)(?=[\\s,}\\]]|$)");
        }
    }

    /** 返回使用默认中性敏感键与默认长度上限的共享实例。 */
    public static SensitiveDataSanitizer defaults() {
        return DEFAULT_INSTANCE;
    }

    /** 创建自定义脱敏器构建器（默认预置 {@link #DEFAULT_SENSITIVE_KEYS}）。 */
    public static Builder builder() {
        return new Builder();
    }

    /** 脱敏 Query 字符串并安全截断至 {@link #maxQueryLength()}（达到上限后提前停止构造）。 */
    public String sanitizeQuery(String rawQuery) {
        if (rawQuery == null || rawQuery.isEmpty()) {
            return null;
        }
        return sanitizeFormPairs(rawQuery, maxQueryLength);
    }

    /**
     * 按 Content-Type 脱敏请求体字节并按 UTF-8 字符边界安全截断至 {@link #maxBodySnippetBytes()}。
     *
     * @param body        原始请求体字节（{@code null} 或空数组返回 {@code null}）
     * @param contentType HTTP {@code Content-Type} 头值（可为 {@code null}；包含
     *                    {@code application/x-www-form-urlencoded} 时按表单脱敏；
     *                    为 {@code null} 且内容不以 JSON 起始符开头时同时执行表单兜底）
     */
    public String sanitizeBodySnippet(byte[] body, String contentType) {
        if (body == null || body.length == 0) {
            return null;
        }
        if (contentType != null && contentType.toLowerCase(Locale.ROOT).contains(FORM_URLENCODED_TOKEN)) {
            return sanitizeBodySnippet(body, true);
        }
        String text = TextTruncators.truncateUtf8(body, maxBodySnippetBytes);
        String jsonSanitized = sanitizeJsonText(text);
        if (contentType == null || contentType.isBlank()) {
            String stripped = jsonSanitized.stripLeading();
            if (!stripped.startsWith("{") && !stripped.startsWith("[") && jsonSanitized.indexOf('=') >= 0) {
                return sanitizeFormPairs(jsonSanitized, Integer.MAX_VALUE);
            }
        }
        return jsonSanitized;
    }

    /**
     * 脱敏请求体字节并按 UTF-8 字符边界安全截断。
     *
     * @param body        原始请求体字节
     * @param formEncoded {@code true} 按表单键值对脱敏；{@code false} 按 JSON 字段脱敏
     */
    public String sanitizeBodySnippet(byte[] body, boolean formEncoded) {
        if (body == null || body.length == 0) {
            return null;
        }
        String text = TextTruncators.truncateUtf8(body, maxBodySnippetBytes);
        if (formEncoded) {
            return sanitizeFormPairs(text, Integer.MAX_VALUE);
        }
        return sanitizeJsonText(text);
    }

    String sanitizeJsonText(String text) {
        if (jsonStringPattern == null) {
            return text;
        }
        String result = jsonStringPattern.matcher(text).replaceAll("$1" + quotedMask + "$3");
        return jsonScalarPattern.matcher(result).replaceAll("$1\"" + quotedMask + "\"");
    }

    private String sanitizeFormPairs(String raw, int maxLen) {
        StringBuilder sb = new StringBuilder(Math.min(raw.length(), Math.min(maxLen, 512)));
        int start = 0;
        int len = raw.length();
        while (start <= len && sb.length() < maxLen) {
            int amp = raw.indexOf('&', start);
            int end = amp < 0 ? len : amp;
            if (end > start) {
                String pair = raw.substring(start, end);
                int eq = pair.indexOf('=');
                String rawKey = eq < 0 ? pair : pair.substring(0, eq);
                if (sb.length() > 0) {
                    sb.append('&');
                }
                if (isSensitiveKey(rawKey)) {
                    sb.append(rawKey).append('=').append(mask);
                } else {
                    sb.append(pair);
                }
            }
            if (amp < 0) {
                break;
            }
            start = amp + 1;
        }
        return maxLen == Integer.MAX_VALUE ? sb.toString() : TextTruncators.truncate(sb.toString(), maxLen);
    }

    private boolean isSensitiveKey(String rawKey) {
        if (sensitiveKeys.isEmpty() || rawKey == null || rawKey.isEmpty()) {
            return false;
        }
        String normalized = decodePercentLenient(rawKey).strip().toLowerCase(Locale.ROOT);
        return sensitiveKeys.contains(normalized);
    }

    /** 宽松解码百分号编码与 '+'（解码失败保留原字符，绝不抛异常影响日志记录）。 */
    private static String decodePercentLenient(String raw) {
        if (raw.indexOf('%') < 0 && raw.indexOf('+') < 0) {
            return raw;
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '+') {
                out.write(' ');
            } else if (c == '%' && i + 2 < raw.length()) {
                int hi = Character.digit(raw.charAt(i + 1), 16);
                int lo = Character.digit(raw.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    out.write((hi << 4) | lo);
                    i += 2;
                    continue;
                }
                out.write('%');
            } else {
                int cp = raw.codePointAt(i);
                byte[] utf8 = new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8);
                out.write(utf8, 0, utf8.length);
                i += Character.charCount(cp) - 1;
            }
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    public Set<String> sensitiveKeys() {
        return sensitiveKeys;
    }

    /** 返回当前脱敏替换掩码。 */
    public String mask() {
        return mask;
    }

    public int maxQueryLength() {
        return maxQueryLength;
    }

    public int maxBodySnippetBytes() {
        return maxBodySnippetBytes;
    }

    /** {@link SensitiveDataSanitizer} 构建器。 */
    public static final class Builder {

        private final Set<String> keys = new LinkedHashSet<>(DEFAULT_SENSITIVE_KEYS);
        private String mask = DEFAULT_MASK;
        private int maxQueryLength = DEFAULT_MAX_QUERY_LENGTH;
        private int maxBodySnippetBytes = DEFAULT_MAX_BODY_SNIPPET_BYTES;

        private Builder() {
        }

        /** 在默认敏感键基础上追加业务自定义敏感键（忽略大小写）。 */
        public Builder additionalKeys(String... extraKeys) {
            if (extraKeys != null) {
                for (String key : extraKeys) {
                    addNormalizedKey(key);
                }
            }
            return this;
        }

        /** 在默认敏感键基础上追加业务自定义敏感键集合。 */
        public Builder additionalKeys(Collection<String> extraKeys) {
            if (extraKeys != null) {
                for (String key : extraKeys) {
                    addNormalizedKey(key);
                }
            }
            return this;
        }

        /** 完全替换敏感键集合。 */
        public Builder sensitiveKeys(Collection<String> customKeys) {
            Objects.requireNonNull(customKeys, "customKeys must not be null");
            keys.clear();
            for (String key : customKeys) {
                addNormalizedKey(key);
            }
            return this;
        }

        /** 设置脱敏替换掩码（默认 {@code ***}）。 */
        public Builder mask(String mask) {
            this.mask = Objects.requireNonNull(mask, "mask must not be null");
            return this;
        }

        /** 设置 Query 最大截断字符数（须 {@code > 0}）。 */
        public Builder maxQueryLength(int maxQueryLength) {
            if (maxQueryLength <= 0) {
                throw new IllegalArgumentException("maxQueryLength must be positive: " + maxQueryLength);
            }
            this.maxQueryLength = maxQueryLength;
            return this;
        }

        /** 设置 Body 摘要最大字节数（须 {@code > 0}）。 */
        public Builder maxBodySnippetBytes(int maxBodySnippetBytes) {
            if (maxBodySnippetBytes <= 0) {
                throw new IllegalArgumentException("maxBodySnippetBytes must be positive: " + maxBodySnippetBytes);
            }
            this.maxBodySnippetBytes = maxBodySnippetBytes;
            return this;
        }

        public SensitiveDataSanitizer build() {
            return new SensitiveDataSanitizer(new LinkedHashSet<>(keys), mask, maxQueryLength, maxBodySnippetBytes);
        }

        private void addNormalizedKey(String key) {
            if (key != null && !key.isBlank()) {
                keys.add(key.strip().toLowerCase(Locale.ROOT));
            }
        }
    }
}
