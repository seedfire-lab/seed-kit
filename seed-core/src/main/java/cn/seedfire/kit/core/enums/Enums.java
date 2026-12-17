package cn.seedfire.kit.core.enums;

import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;

/**
 * 枚举安全解析工具。
 *
 * <p>适用于配置项、数据库字段、外部参数转枚举场景：解析失败时快速抛出携带字段名与允许值清单的
 * {@link IllegalArgumentException}，便于第一时间定位脏配置而非静默降级。
 */
public final class Enums {

    private Enums() {
    }

    /**
     * 按精确名称解析枚举值（自动去除首尾空白）。
     *
     * @param type      目标枚举类型
     * @param raw       原始字符串（{@code null} 或纯空白返回 {@code null}）
     * @param fieldName 字段或配置名（用于错误信息定位）
     * @param <E>       枚举类型
     * @return 解析后的枚举常量，或 {@code null}
     * @throws IllegalArgumentException 非法枚举值时抛出
     */
    public static <E extends Enum<E>> E parse(Class<E> type, String raw, String fieldName) {
        Objects.requireNonNull(type, "type must not be null");
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String normalized = raw.trim();
        try {
            return Enum.valueOf(type, normalized);
        } catch (IllegalArgumentException ex) {
            throw invalidValueException(type, normalized, fieldName, ex);
        }
    }

    /**
     * 忽略大小写解析枚举值（自动去除首尾空白，使用 {@link Locale#ROOT} 匹配）。
     *
     * @param type      目标枚举类型
     * @param raw       原始字符串（{@code null} 或纯空白返回 {@code null}）
     * @param fieldName 字段或配置名（用于错误信息定位）
     * @param <E>       枚举类型
     * @return 解析后的枚举常量，或 {@code null}
     * @throws IllegalArgumentException 非法枚举值时抛出
     */
    public static <E extends Enum<E>> E parseIgnoreCase(Class<E> type, String raw, String fieldName) {
        Objects.requireNonNull(type, "type must not be null");
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String normalized = raw.trim();
        for (E constant : type.getEnumConstants()) {
            if (constant.name().equalsIgnoreCase(normalized)) {
                return constant;
            }
        }
        throw invalidValueException(type, normalized, fieldName, null);
    }

    /**
     * 解析枚举值，若输入为 {@code null}、空白或不匹配则返回默认值。
     */
    public static <E extends Enum<E>> E parseOrDefault(Class<E> type, String raw, E defaultValue) {
        Objects.requireNonNull(type, "type must not be null");
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        String normalized = raw.trim();
        for (E constant : type.getEnumConstants()) {
            if (constant.name().equals(normalized)) {
                return constant;
            }
        }
        return defaultValue;
    }

    private static <E extends Enum<E>> IllegalArgumentException invalidValueException(
            Class<E> type, String normalized, String fieldName, Throwable cause) {
        String label = (fieldName == null || fieldName.isBlank()) ? type.getSimpleName() : fieldName;
        String message = "Invalid enum value for " + label + ": '" + normalized
                + "', allowed values=" + Arrays.toString(type.getEnumConstants());
        return cause == null ? new IllegalArgumentException(message) : new IllegalArgumentException(message, cause);
    }
}
