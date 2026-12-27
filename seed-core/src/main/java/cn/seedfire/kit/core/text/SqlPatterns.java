package cn.seedfire.kit.core.text;

/**
 * SQL {@code LIKE} / {@code ILIKE} 模糊查询安全转义工具（纯 JDK 零依赖、无状态）。
 *
 * <p>配合参数化 SQL 与显式 {@code ESCAPE '\'} 使用，防止用户输入中的 {@code %}、{@code _}、{@code \}
 * 触发通配符逃逸、全表扫描或意外误匹配。
 */
public final class SqlPatterns {

    /** 默认 SQL {@code LIKE} 转义字符（配合 {@code LIKE ? ESCAPE '\'}）。 */
    public static final char DEFAULT_ESCAPE_CHAR = '\\';

    private SqlPatterns() {
    }

    /**
     * 使用默认转义字符（{@code \}）转义 SQL {@code LIKE} 通配符（{@code \}、{@code %}、{@code _}）。
     *
     * @param keyword 原始关键字（{@code null} 返回 {@code null}）
     */
    public static String escapeLike(String keyword) {
        return escapeLike(keyword, DEFAULT_ESCAPE_CHAR);
    }

    /**
     * 使用指定转义字符转义 SQL {@code LIKE} 通配符（转义符自身、{@code %}、{@code _}）。
     *
     * @param keyword    原始关键字（{@code null} 返回 {@code null}）
     * @param escapeChar SQL {@code ESCAPE} 子句对应的转义字符（不可为 {@code %}、{@code _}、{@code \0} 或空白字符）
     * @throws IllegalArgumentException {@code escapeChar} 为非法转义字符时抛出
     */
    public static String escapeLike(String keyword, char escapeChar) {
        if (escapeChar == '%' || escapeChar == '_' || escapeChar == '\0' || Character.isWhitespace(escapeChar)) {
            throw new IllegalArgumentException("Invalid SQL LIKE escape character: " + escapeChar);
        }
        if (keyword == null) {
            return null;
        }
        var escapedBuilder = new StringBuilder(keyword.length() + 8);
        for (int i = 0; i < keyword.length(); i++) {
            char ch = keyword.charAt(i);
            if (ch == escapeChar || ch == '%' || ch == '_') {
                escapedBuilder.append(escapeChar);
            }
            escapedBuilder.append(ch);
        }
        return escapedBuilder.toString();
    }

    /**
     * 构造包含匹配模式（{@code %escaped%}，先去除首尾空白；为空或纯空白时返回 {@code null}）。
     */
    public static String containsLike(String keyword) {
        String stripped = stripToNull(keyword);
        return stripped == null ? null : "%" + escapeLike(stripped) + "%";
    }

    /**
     * 构造前缀匹配模式（{@code escaped%}，先去除首尾空白；为空或纯空白时返回 {@code null}）。
     */
    public static String startsWithLike(String keyword) {
        String stripped = stripToNull(keyword);
        return stripped == null ? null : escapeLike(stripped) + "%";
    }

    private static String stripToNull(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.strip();
    }
}
