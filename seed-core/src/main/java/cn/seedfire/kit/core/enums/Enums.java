package cn.seedfire.kit.core.enums;

import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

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
     * 按精确名称解析枚举值（使用 {@link String#strip()} 去除首尾 Unicode 空白）。
     *
     * @param type 目标枚举类型（非 null）
     * @param raw  原始字符串（{@code null} 或纯空白返回 {@code null}）
     * @param <E>  枚举类型
     * @return 解析后的枚举常量，或 {@code null}
     * @throws NullPointerException     {@code type} 为 {@code null} 时抛出
     * @throws IllegalArgumentException 非法枚举值或 {@code type} 非具体枚举类型时抛出
     */
    public static <E extends Enum<E>> E parse(Class<E> type, String raw) {
        return parse(type, raw, null);
    }

    /**
     * 按精确名称解析枚举值（使用 {@link String#strip()} 去除首尾 Unicode 空白）。
     *
     * @param type      目标枚举类型（非 null）
     * @param raw       原始字符串（{@code null} 或纯空白返回 {@code null}）
     * @param fieldName 字段或配置名（用于错误信息定位，可为 {@code null}）
     * @param <E>       枚举类型
     * @return 解析后的枚举常量，或 {@code null}
     * @throws NullPointerException     {@code type} 为 {@code null} 时抛出
     * @throws IllegalArgumentException 非法枚举值或 {@code type} 非具体枚举类型时抛出
     */
    public static <E extends Enum<E>> E parse(Class<E> type, String raw, String fieldName) {
        E[] constants = requireEnumConstants(type);
        if (raw == null || raw.isBlank()) {
            return null;
        }
        var normalized = raw.strip();
        E matched = findExactMatch(constants, normalized);
        if (matched != null) {
            return matched;
        }
        throw invalidValueException(type, constants, normalized, fieldName);
    }

    /**
     * 忽略大小写解析枚举值（使用 {@link String#strip()} 与 {@link Locale#ROOT} 匹配）。
     *
     * @param type      目标枚举类型（非 null）
     * @param raw       原始字符串（{@code null} 或纯空白返回 {@code null}）
     * @param fieldName 字段或配置名（用于错误信息定位，可为 {@code null}）
     * @param <E>       枚举类型
     * @return 解析后的枚举常量，或 {@code null}
     * @throws NullPointerException     {@code type} 为 {@code null} 时抛出
     * @throws IllegalArgumentException 非法枚举值或 {@code type} 非具体枚举类型时抛出
     */
    public static <E extends Enum<E>> E parseIgnoreCase(Class<E> type, String raw, String fieldName) {
        E[] constants = requireEnumConstants(type);
        if (raw == null || raw.isBlank()) {
            return null;
        }
        var normalized = raw.strip();
        E matched = findIgnoreCaseMatch(constants, normalized);
        if (matched != null) {
            return matched;
        }
        throw invalidValueException(type, constants, normalized, fieldName);
    }

    /** 按精确名称查找枚举值，未命中或空白时返回 {@link Optional#empty()}（不抛异常）。 */
    public static <E extends Enum<E>> Optional<E> find(Class<E> type, String raw) {
        E[] constants = requireEnumConstants(type);
        if (raw == null || raw.isBlank()) {
            return Optional.empty();
        }
        return Optional.ofNullable(findExactMatch(constants, raw.strip()));
    }

    /** 忽略大小写查找枚举值（{@link Locale#ROOT}），未命中或空白时返回 {@link Optional#empty()}（不抛异常）。 */
    public static <E extends Enum<E>> Optional<E> findIgnoreCase(Class<E> type, String raw) {
        E[] constants = requireEnumConstants(type);
        if (raw == null || raw.isBlank()) {
            return Optional.empty();
        }
        return Optional.ofNullable(findIgnoreCaseMatch(constants, raw.strip()));
    }

    /** 解析枚举值，若输入为 {@code null}、空白或不匹配则返回默认值。 */
    public static <E extends Enum<E>> E parseOrDefault(Class<E> type, String raw, E defaultValue) {
        return find(type, raw).orElse(defaultValue);
    }

    private static <E extends Enum<E>> E findExactMatch(E[] constants, String normalized) {
        for (E constant : constants) {
            if (constant.name().equals(normalized)) {
                return constant;
            }
        }
        return null;
    }

    private static <E extends Enum<E>> E findIgnoreCaseMatch(E[] constants, String normalized) {
        var upperName = normalized.toUpperCase(Locale.ROOT);
        for (E constant : constants) {
            if (constant.name().toUpperCase(Locale.ROOT).equals(upperName)) {
                return constant;
            }
        }
        return null;
    }

    private static <E extends Enum<E>> E[] requireEnumConstants(Class<E> type) {
        Objects.requireNonNull(type, "type must not be null");
        E[] constants = type.getEnumConstants();
        if (constants == null) {
            throw new IllegalArgumentException("Not a concrete enum class: " + type.getName());
        }
        return constants;
    }

    private static <E extends Enum<E>> IllegalArgumentException invalidValueException(
            Class<E> type, E[] constants, String normalized, String fieldName) {
        String label = (fieldName == null || fieldName.isBlank()) ? type.getSimpleName() : fieldName;
        return new IllegalArgumentException(
                "Invalid enum value for " + label + ": '" + normalized
                        + "', allowed values=" + Arrays.toString(constants));
    }
}
