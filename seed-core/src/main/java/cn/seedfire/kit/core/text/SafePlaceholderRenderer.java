package cn.seedfire.kit.core.text;

import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 防 SSTI（服务端模板注入）的安全占位符渲染器（纯 JDK 零依赖、无状态）。
 *
 * <p><b>安全契约</b>：
 * <ul>
 *   <li>仅匹配简单变量占位符 {@code ${varName}}（{@code [a-zA-Z0-9_]+}），零表达式求值；</li>
 *   <li>强制校验变量白名单，未声明或值为 {@code null} 时抛出 {@link IllegalArgumentException}；</li>
 *   <li>采用 {@link StringBuilder} 单趟手工切片拼接，天然免疫 {@code Matcher.appendReplacement} 对 {@code $}/{@code \}
 *       的转义异常以及参数值中嵌套 {@code ${other}} 触发的二次展开风险；</li>
 *   <li>同步生成用于外发的 {@code renderedText} 与用于审计落库的 {@code maskedText}（由模板级 {@code maskValues} 控制）。</li>
 * </ul>
 */
public final class SafePlaceholderRenderer {

    /** 默认占位符脱敏掩码。 */
    public static final String DEFAULT_MASK = "***";

    private static final Pattern PLACEHOLDER_PATTERN = Pattern.compile("\\$\\{([a-zA-Z0-9_]+)}");    // 简单变量占位符正则

    private SafePlaceholderRenderer() {
    }

    /** 渲染结果：同时携带真实发送文本与可安全落库的脱敏文本。 */
    public record RenderResult(
            String renderedText,    // 真实渲染结果
            String maskedText       // 审计/日志留存文本（maskValues=false 时与 renderedText 相同）
    ) {
    }

    /** 便捷渲染纯文本模板（不做 HTML 转义）。 */
    public static RenderResult renderPlainText(String template,
                                               Collection<String> allowedVariables,
                                               Map<String, ?> params,
                                               boolean maskValues) {
        return render(template, allowedVariables, params, false, maskValues);
    }

    /** 便捷渲染 HTML 模板（自动对变量值转义 {@code & < > " '} 防 XSS）。 */
    public static RenderResult renderHtml(String template,
                                          Collection<String> allowedVariables,
                                          Map<String, ?> params,
                                          boolean maskValues) {
        return render(template, allowedVariables, params, true, maskValues);
    }

    /**
     * 执行白名单安全占位符渲染。
     *
     * @param template         模板原文（不可为 {@code null}）
     * @param allowedVariables 允许出现的占位符变量白名单（不可为 {@code null}；为空集合时拒绝任何占位符）
     * @param params           变量值映射（可为 {@code null}，等价于空映射）
     * @param escapeHtml       是否对变量值执行 HTML 实体转义（{@code & < > " '}）
     * @param maskValues       是否在 {@code maskedText} 中将所有占位符值替换为 {@value #DEFAULT_MASK}
     * @return 渲染与脱敏结果
     * @throws IllegalArgumentException 模板中出现白名单外变量，或变量对应值为 {@code null} 时抛出
     */
    public static RenderResult render(String template,
                                      Collection<String> allowedVariables,
                                      Map<String, ?> params,
                                      boolean escapeHtml,
                                      boolean maskValues) {
        Objects.requireNonNull(template, "template must not be null");
        Objects.requireNonNull(allowedVariables, "allowedVariables must not be null");

        Set<String> allowedVariableSet = new HashSet<>(allowedVariables);
        Map<String, ?> safeParams = params == null ? Collections.emptyMap() : params;

        var matcher = PLACEHOLDER_PATTERN.matcher(template);
        var renderedBuilder = new StringBuilder(template.length() + 32);
        var maskedBuilder = new StringBuilder(template.length() + 32);
        int lastEnd = 0;

        // 单趟手工切片替换，杜绝二次展开与转义异常
        while (matcher.find()) {
            var literalChunk = template.substring(lastEnd, matcher.start());
            renderedBuilder.append(literalChunk);
            maskedBuilder.append(literalChunk);

            var rawValue = requireAllowedValue(matcher.group(1), allowedVariableSet, safeParams);
            var renderedValue = escapeHtml ? escapeHtml(rawValue) : rawValue;
            renderedBuilder.append(renderedValue);
            maskedBuilder.append(maskValues ? DEFAULT_MASK : renderedValue);

            lastEnd = matcher.end();
        }

        if (lastEnd < template.length()) {
            var tailChunk = template.substring(lastEnd);
            renderedBuilder.append(tailChunk);
            maskedBuilder.append(tailChunk);
        }
        return new RenderResult(renderedBuilder.toString(), maskedBuilder.toString());
    }

    private static String requireAllowedValue(String variableName,
                                              Set<String> allowedVariableSet,
                                              Map<String, ?> safeParams) {
        if (!allowedVariableSet.contains(variableName)) {
            throw new IllegalArgumentException("Placeholder variable is not allowed: " + variableName);
        }
        Object rawValue = safeParams.get(variableName);
        if (rawValue == null) {
            throw new IllegalArgumentException("Missing value for placeholder variable: " + variableName);
        }
        return String.valueOf(rawValue);
    }

    private static String escapeHtml(String value) {
        var escapedBuilder = new StringBuilder(value.length() + 16);
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            switch (ch) {
                case '&' -> escapedBuilder.append("&amp;");
                case '<' -> escapedBuilder.append("&lt;");
                case '>' -> escapedBuilder.append("&gt;");
                case '"' -> escapedBuilder.append("&quot;");
                case '\'' -> escapedBuilder.append("&#39;");
                default -> escapedBuilder.append(ch);
            }
        }
        return escapedBuilder.toString();
    }
}
