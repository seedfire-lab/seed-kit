package cn.seedfire.kit.core.text;

import java.nio.charset.StandardCharsets;

/**
 * 编码安全的文本与字节截断工具。
 *
 * <p>确保截断操作不会落在 UTF-8 多字节字符中间或 UTF-16 代理对（如 Emoji）中间，
 * 避免日志摘要、数据库列宽限制或协议分片中出现 {@code U+FFFD} 乱码字符。
 */
public final class TextTruncators {

    private TextTruncators() {
    }

    /**
     * 找到 {@code <= maxBytes} 且不落在多字节 UTF-8 字符中间的最大前缀字节长度。
     *
     * @param bytes    UTF-8 编码字节数组
     * @param maxBytes 允许的最大字节数（{@code <= 0} 返回 {@code 0}）
     * @return 安全前缀字节长度
     */
    public static int utf8SafePrefixLength(byte[] bytes, int maxBytes) {
        if (bytes == null || bytes.length == 0 || maxBytes <= 0) {
            return 0;
        }
        if (bytes.length <= maxBytes) {
            return bytes.length;
        }
        int end = maxBytes;
        while (end > 0 && (bytes[end] & 0xC0) == 0x80) {
            end--;
        }
        return end;
    }

    /**
     * 将 UTF-8 字节数组按最大字节上限安全解码为字符串（不会切碎末尾多字节字符）。
     *
     * @param bytes    UTF-8 编码字节数组（{@code null} 返回 {@code null}）
     * @param maxBytes 最大字节数
     */
    public static String truncateUtf8(byte[] bytes, int maxBytes) {
        if (bytes == null) {
            return null;
        }
        int safeLen = utf8SafePrefixLength(bytes, maxBytes);
        return new String(bytes, 0, safeLen, StandardCharsets.UTF_8);
    }

    /**
     * 按 UTF-16 {@code char}（code unit）长度安全截断字符串，避免切断高低代理对（如 1 个 Emoji 占 2 个 {@code char}）。
     *
     * @param value     原始字符串（{@code null} 返回 {@code null}）
     * @param maxLength 最大 UTF-16 {@code char} 长度（{@code <= 0} 返回空串）
     */
    public static String truncate(String value, int maxLength) {
        if (value == null) {
            return null;
        }
        if (maxLength <= 0) {
            return "";
        }
        if (value.length() <= maxLength) {
            return value;
        }
        int end = maxLength;
        if (Character.isHighSurrogate(value.charAt(end - 1))) {
            end--;
        }
        return value.substring(0, end);
    }
}
