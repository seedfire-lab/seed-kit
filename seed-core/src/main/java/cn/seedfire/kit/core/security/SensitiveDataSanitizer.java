package cn.seedfire.kit.core.security;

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
 *   <li>JSON 字符串脱敏支持值内含转义引号（{@code \"}），防止敏感值在转义符后半段泄露；</li>
 *   <li>JSON 摘要在达到字节上限被截断、缺失末尾闭合引号时，依然对已出现的敏感值前缀执行脱敏。</li>
 * </ul>
 *
 * <p><b>注意</b>：正则脱敏定位为日志/审计防泄露兜底，不替代强结构化字段脱敏。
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
    private final Pattern jsonPattern;
    private final Pattern formPattern;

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
            this.jsonPattern = null;
            this.formPattern = null;
        } else {
            String alternation = sensitiveKeys.stream()
                    .map(Pattern::quote)
                    .collect(Collectors.joining("|"));
            // 兼容 JSON 字符串内转义字符（\" / \\）及截断在敏感值中间缺失闭合引号（$）的场景
            this.jsonPattern = Pattern.compile(
                    "(?i)(\\x22(?:" + alternation + ")\\x22\\s*:\\s*\\x22)((?:\\\\.|[^\\\\\\x22])*)(\\x22|$)");
            this.formPattern = Pattern.compile(
                    "(?i)(^|&)((?:" + alternation + ")=)([^&]*)");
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

    /** 脱敏 Query 字符串并安全截断至 {@link #maxQueryLength()}。 */
    public String sanitizeQuery(String rawQuery) {
        if (rawQuery == null || rawQuery.isEmpty()) {
            return null;
        }
        StringBuilder sb = new StringBuilder(Math.min(rawQuery.length(), maxQueryLength));
        for (String pair : rawQuery.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int idx = pair.indexOf('=');
            String key = idx < 0 ? pair : pair.substring(0, idx);
            if (sb.length() > 0) {
                sb.append('&');
            }
            if (sensitiveKeys.contains(key.toLowerCase(Locale.ROOT))) {
                sb.append(key).append('=').append(mask);
            } else {
                sb.append(pair);
            }
        }
        return TextTruncators.truncate(sb.toString(), maxQueryLength);
    }

    /**
     * 按 Content-Type 脱敏请求体字节并按 UTF-8 字符边界安全截断至 {@link #maxBodySnippetBytes()}。
     *
     * @param body        原始请求体字节（{@code null} 或空数组返回 {@code null}）
     * @param contentType HTTP {@code Content-Type} 头值（可为 {@code null}，包含
     *                    {@code application/x-www-form-urlencoded} 时按表单脱敏，否则按 JSON 脱敏）
     */
    public String sanitizeBodySnippet(byte[] body, String contentType) {
        boolean formEncoded = contentType != null
                && contentType.toLowerCase(Locale.ROOT).contains(FORM_URLENCODED_TOKEN);
        return sanitizeBodySnippet(body, formEncoded);
    }

    /**
     * 脱敏请求体字节并按 UTF-8 字符边界安全截断。
     *
     * @param body        原始请求体字节
     * @param formEncoded {@code true} 按表单键值对脱敏；{@code false} 按 JSON 字符串字段脱敏
     */
    public String sanitizeBodySnippet(byte[] body, boolean formEncoded) {
        if (body == null || body.length == 0) {
            return null;
        }
        String text = TextTruncators.truncateUtf8(body, maxBodySnippetBytes);
        if (formEncoded) {
            return formPattern == null ? text : formPattern.matcher(text).replaceAll("$1$2" + quotedMask);
        }
        return jsonPattern == null ? text : jsonPattern.matcher(text).replaceAll("$1" + quotedMask + "$3");
    }

    public Set<String> sensitiveKeys() {
        return sensitiveKeys;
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
                keys.add(key.trim().toLowerCase(Locale.ROOT));
            }
        }
    }
}
