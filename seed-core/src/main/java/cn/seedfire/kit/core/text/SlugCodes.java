package cn.seedfire.kit.core.text;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * 星火生态通用短码（Slug Code）校验与归一化工具（纯 JDK 零依赖、无状态）。
 *
 * <p>适用于 {@code routeCode}、{@code templateCode}、{@code channelCode}、{@code merchantCode}、{@code ruleCode}
 * 等跨系统业务编码：须以小写字母或数字开头，总长 2~64 位，仅允许小写字母、数字、下划线与连字符。
 */
public final class SlugCodes {

    /** 标准短码格式正则（{@code ^[a-z0-9][a-z0-9_-]{1,63}$}）。 */
    public static final Pattern PATTERN = Pattern.compile("^[a-z0-9][a-z0-9_-]{1,63}$");

    private SlugCodes() {
    }

    /** 严格校验给定编码是否符合标准短码格式（不做自动裁剪或大小写转换）。 */
    public static boolean isValid(String code) {
        return code != null && PATTERN.matcher(code).matches();
    }

    /**
     * 严格校验标准短码格式，非法时抛出带字段名说明的 {@link IllegalArgumentException}。
     */
    public static String requireValid(String code, String fieldName) {
        if (!isValid(code)) {
            String label = (fieldName == null || fieldName.isBlank()) ? "code" : fieldName.strip();
            throw new IllegalArgumentException(label + " must match ^[a-z0-9][a-z0-9_-]{1,63}$: " + code);
        }
        return code;
    }

    /**
     * 去除首尾空白并按 {@link Locale#ROOT} 转为小写后执行格式校验，合法返回归一化后的短码。
     */
    public static String normalize(String code, String fieldName) {
        if (code == null) {
            return requireValid(null, fieldName);
        }
        return requireValid(code.strip().toLowerCase(Locale.ROOT), fieldName);
    }
}
