package cn.seedfire.kit.core.text;

/**
 * 不可见字符与控制字符清洗工具（纯 JDK 零依赖，无命中时零分配原样返回）。
 *
 * <p>精准基于 Unicode Control（{@code Cc}）与 Format（{@code Cf}）类别判定，避免正则 {@code \p{C}} 误伤
 * 未分配码点（{@code Cn}）导致 JDK 17 / 21 / 25 对新版本 Emoji 与扩展汉字行为不一致。
 *
 * @since 0.5.1
 */
public final class TextNormalizers {

    private TextNormalizers() {
    }

    /**
     * 移除不可见格式字符（{@code Cf}，如零宽空格 {@code U+200B}、方向标记 {@code U+200E}、BOM {@code U+FEFF}）
     * 及其他非空白控制字符（{@code Cc}），保留常规空格 {@code ' '}、{@code \t}、{@code \n} 与 {@code \r}。
     *
     * <p>适用于备注、地址、多行文本等需保留换行的输入清洗。注意：{@code Cf} 包含零宽连接符 {@code U+200D}（ZWJ），
     * 依赖 ZWJ 连接的复合 Emoji 会被拆分为基础 Emoji，单码点 Emoji 不受影响。
     *
     * @param input 原始文本（{@code null} 返回 {@code null}）
     * @return 清洗后的文本
     */
    public static String removeInvisible(String input) {
        return filterControlAndFormat(input, true);
    }

    /**
     * 移除全部 Unicode 控制字符（{@code Cc}，含 {@code \r}、{@code \n}、{@code \t}）与不可见格式字符（{@code Cf}），
     * 保留常规空格 {@code ' '}、正常文字与单码点 Emoji（{@code Cf} 含 {@code U+200D} ZWJ，复合 Emoji 会被拆分）。
     *
     * <p>适用于姓名、手机号、业务单号、表格导入单行单元格清洗。
     *
     * @param input 原始文本（{@code null} 返回 {@code null}）
     * @return 清洗后的文本
     */
    public static String removeAllControlChars(String input) {
        return filterControlAndFormat(input, false);
    }

    private static String filterControlAndFormat(String input, boolean preserveLineWhitespace) {
        if (input == null || input.isEmpty()) {
            return input;
        }
        int length = input.length();
        StringBuilder cleanedBuilder = null;

        // 按 Unicode 码点单趟扫描，无命中时直接原样返回，零对象分配
        for (int index = 0; index < length; ) {
            int codePoint = input.codePointAt(index);
            int charCount = Character.charCount(codePoint);
            if (shouldStrip(codePoint, preserveLineWhitespace)) {
                if (cleanedBuilder == null) {
                    cleanedBuilder = new StringBuilder(length);
                    cleanedBuilder.append(input, 0, index);
                }
            } else if (cleanedBuilder != null) {
                cleanedBuilder.appendCodePoint(codePoint);
            }
            index += charCount;
        }
        return cleanedBuilder == null ? input : cleanedBuilder.toString();
    }

    private static boolean shouldStrip(int codePoint, boolean preserveLineWhitespace) {
        if (preserveLineWhitespace && (codePoint == '\t' || codePoint == '\n' || codePoint == '\r')) {
            return false;
        }
        int type = Character.getType(codePoint);
        return type == Character.CONTROL || type == Character.FORMAT;
    }
}
