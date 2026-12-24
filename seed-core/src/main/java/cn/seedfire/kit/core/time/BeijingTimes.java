package cn.seedfire.kit.core.time;

import java.time.Clock;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.Period;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoField;
import java.time.temporal.TemporalAccessor;
import java.time.temporal.TemporalQueries;
import java.util.Objects;

/**
 * 北京时间（{@code Asia/Shanghai}）与 UTC {@link Instant}、{@link LocalDate}/{@link LocalDateTime} 及纪元时间戳互转工具。
 *
 * <p>设计约定：
 * <ul>
 *   <li>仅暴露 {@link #ZONE_ID}（{@code Asia/Shanghai}），不暴露固定 {@code +08:00} 偏移常量以规避历史夏令时偏差；</li>
 *   <li>所有字符串解析方法先执行 {@link String#strip()} 并在失败时统一抛出 {@link IllegalArgumentException}（保留 cause）；</li>
 *   <li>{@code long} 时间戳转换通过方法名强制区分 {@code EpochMillis} 与 {@code EpochSeconds}，严禁按位数猜测。</li>
 * </ul>
 *
 * @since 0.5.1
 */
public final class BeijingTimes {

    /** 中国标准时区标识（{@code Asia/Shanghai}）。 */
    public static final ZoneId ZONE_ID = ZoneId.of("Asia/Shanghai");

    private BeijingTimes() {
    }

    // ---------- Instant → 北京时间字符串 / 本地时间 ----------

    /** 按默认格式 {@link BeijingTimeFormat#DATE_SECOND} 将 {@link Instant} 格式化为北京时间字符串（{@code null} 返回 {@code null}）。 */
    public static String format(Instant instant) {
        return format(instant, BeijingTimeFormat.DATE_SECOND);
    }

    /** 按指定预编译格式将 {@link Instant} 格式化为北京时间字符串（{@code instant} 为 {@code null} 返回 {@code null}）。 */
    public static String format(Instant instant, BeijingTimeFormat format) {
        Objects.requireNonNull(format, "format must not be null");
        if (instant == null) {
            return null;
        }
        return format.formatter().format(instant);
    }

    /** 按自定义 {@link DateTimeFormatter}（强制绑定 {@link #ZONE_ID}）格式化 {@link Instant}（{@code instant} 为 {@code null} 返回 {@code null}）。 */
    public static String format(Instant instant, DateTimeFormatter formatter) {
        Objects.requireNonNull(formatter, "formatter must not be null");
        if (instant == null) {
            return null;
        }
        return formatter.withZone(ZONE_ID).format(instant);
    }

    /** 将 {@link Instant} 转为北京时区 {@link LocalDate}（{@code null} 返回 {@code null}）。 */
    public static LocalDate toLocalDate(Instant instant) {
        return instant == null ? null : instant.atZone(ZONE_ID).toLocalDate();
    }

    /** 将 {@link Instant} 转为北京时区 {@link LocalDateTime}（{@code null} 返回 {@code null}）。 */
    public static LocalDateTime toLocalDateTime(Instant instant) {
        return instant == null ? null : LocalDateTime.ofInstant(instant, ZONE_ID);
    }

    /** 将 {@link Instant} 转为北京时区 {@link ZonedDateTime}（{@code null} 返回 {@code null}）。 */
    public static ZonedDateTime toZonedDateTime(Instant instant) {
        return instant == null ? null : instant.atZone(ZONE_ID);
    }

    // ---------- 北京时间字符串 → Instant / LocalDate ----------

    /** 按默认格式 {@link BeijingTimeFormat#DATE_SECOND} 将北京时间字符串解析为 {@link Instant}。 */
    public static Instant parseInstant(String text) {
        return parseInstant(text, BeijingTimeFormat.DATE_SECOND);
    }

    /**
     * 按指定预编译格式将北京时间字符串解析为 {@link Instant}；纯日期格式按当日 {@code 00:00:00} 转换。
     *
     * @throws NullPointerException     {@code format} 为 {@code null} 时抛出
     * @throws IllegalArgumentException {@code format} 不含日期、输入为空白或格式非法时抛出
     */
    public static Instant parseInstant(String text, BeijingTimeFormat format) {
        requireDateCapableFormat(format);
        var normalizedText = requireNonBlankText(text);
        try {
            if (!format.hasTime()) {
                var parsedDate = LocalDate.parse(normalizedText, format.formatter());
                return startOfDay(parsedDate);
            }
            var parsedDateTime = LocalDateTime.parse(normalizedText, format.formatter());
            return toInstant(parsedDateTime);
        } catch (DateTimeException ex) {
            throw new IllegalArgumentException(
                    "Invalid Beijing time '" + normalizedText + "' for format " + format.name() + " (" + format.pattern() + ")",
                    ex);
        }
    }

    /**
     * 按自定义 {@link DateTimeFormatter}（强制绑定 {@link #ZONE_ID}）解析北京时间字符串为 {@link Instant}；
     * 若格式仅含日期则按当日 {@code 00:00:00} 转换。
     *
     * @throws NullPointerException     {@code formatter} 为 {@code null} 时抛出
     * @throws IllegalArgumentException 输入为空白、格式非法或解析结果不含日期时抛出
     */
    public static Instant parseInstant(String text, DateTimeFormatter formatter) {
        Objects.requireNonNull(formatter, "formatter must not be null");
        var normalizedText = requireNonBlankText(text);
        try {
            TemporalAccessor parsedAccessor = formatter.withZone(ZONE_ID).parse(normalizedText);
            if (parsedAccessor.isSupported(ChronoField.INSTANT_SECONDS)) {
                return Instant.from(parsedAccessor);
            }
            var parsedDate = parsedAccessor.query(TemporalQueries.localDate());
            if (parsedDate == null) {
                throw new IllegalArgumentException("Formatter does not contain a date component for input: '" + normalizedText + "'");
            }
            var excessDays = parsedAccessor.query(DateTimeFormatter.parsedExcessDays());
            if (excessDays != null && !Period.ZERO.equals(excessDays)) {
                parsedDate = parsedDate.plus(excessDays);
            }
            var parsedTime = parsedAccessor.query(TemporalQueries.localTime());
            if (parsedTime != null) {
                return ZonedDateTime.of(parsedDate, parsedTime, ZONE_ID).toInstant();
            }
            return startOfDay(parsedDate);
        } catch (DateTimeException ex) {
            throw new IllegalArgumentException("Invalid Beijing time '" + normalizedText + "' for custom formatter", ex);
        }
    }

    /** 按默认格式 {@link BeijingTimeFormat#DATE} 将日期字符串解析为 {@link LocalDate}。 */
    public static LocalDate parseLocalDate(String text) {
        return parseLocalDate(text, BeijingTimeFormat.DATE);
    }

    /**
     * 按指定含日期的预编译格式解析 {@link LocalDate}。
     *
     * @throws NullPointerException     {@code format} 为 {@code null} 时抛出
     * @throws IllegalArgumentException {@code format} 不含日期、输入为空白或格式非法时抛出
     */
    public static LocalDate parseLocalDate(String text, BeijingTimeFormat format) {
        requireDateCapableFormat(format);
        var normalizedText = requireNonBlankText(text);
        try {
            return LocalDate.parse(normalizedText, format.formatter());
        } catch (DateTimeException ex) {
            throw new IllegalArgumentException(
                    "Invalid Beijing date '" + normalizedText + "' for format " + format.name() + " (" + format.pattern() + ")",
                    ex);
        }
    }

    // ---------- 显式容错解析 ----------

    /** 按默认格式 {@link BeijingTimeFormat#DATE_SECOND} 容错解析 {@link Instant}，空白或格式非法返回 {@code null}。 */
    public static Instant parseInstantOrNull(String text) {
        return parseInstantOrNull(text, BeijingTimeFormat.DATE_SECOND);
    }

    /**
     * 按指定含日期格式容错解析 {@link Instant}；输入为空白或格式非法返回 {@code null}，
     * 传入不含日期的格式枚举（如 {@link BeijingTimeFormat#TIME_SECOND}）视为编程错误直接抛 {@link IllegalArgumentException}。
     */
    public static Instant parseInstantOrNull(String text, BeijingTimeFormat format) {
        requireDateCapableFormat(format);
        if (text == null || text.isBlank()) {
            return null;
        }
        try {
            return parseInstant(text, format);
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    /** 按默认格式 {@link BeijingTimeFormat#DATE} 容错解析 {@link LocalDate}，空白或格式非法返回 {@code null}。 */
    public static LocalDate parseLocalDateOrNull(String text) {
        return parseLocalDateOrNull(text, BeijingTimeFormat.DATE);
    }

    /**
     * 按指定含日期格式容错解析 {@link LocalDate}；输入为空白或格式非法返回 {@code null}，
     * 传入不含日期的格式枚举视为编程错误直接抛 {@link IllegalArgumentException}。
     */
    public static LocalDate parseLocalDateOrNull(String text, BeijingTimeFormat format) {
        requireDateCapableFormat(format);
        if (text == null || text.isBlank()) {
            return null;
        }
        try {
            return parseLocalDate(text, format);
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    // ---------- 本地类型 → Instant ----------

    /** 将北京时区 {@link LocalDateTime} 转为 {@link Instant}（{@code null} 返回 {@code null}）。 */
    public static Instant toInstant(LocalDateTime localDateTime) {
        return localDateTime == null ? null : localDateTime.atZone(ZONE_ID).toInstant();
    }

    /** 返回北京日期当日 {@code 00:00:00} 对应的 {@link Instant}（{@code null} 返回 {@code null}）。 */
    public static Instant startOfDay(LocalDate date) {
        return date == null ? null : date.atStartOfDay(ZONE_ID).toInstant();
    }

    /** 返回北京日期次日 {@code 00:00:00} 对应的右开边界 {@link Instant}（{@code null} 返回 {@code null}）。 */
    public static Instant endOfDayExclusive(LocalDate date) {
        return date == null ? null : date.plusDays(1).atStartOfDay(ZONE_ID).toInstant();
    }

    // ---------- long 显式毫秒/秒互转 ----------

    /** 将纪元毫秒按默认格式 {@link BeijingTimeFormat#DATE_SECOND} 格式化为北京时间字符串。 */
    public static String formatEpochMillis(long epochMillis) {
        return format(Instant.ofEpochMilli(epochMillis), BeijingTimeFormat.DATE_SECOND);
    }

    /** 将纪元毫秒按指定格式格式化为北京时间字符串。 */
    public static String formatEpochMillis(long epochMillis, BeijingTimeFormat format) {
        return format(Instant.ofEpochMilli(epochMillis), format);
    }

    /** 将纪元秒按默认格式 {@link BeijingTimeFormat#DATE_SECOND} 格式化为北京时间字符串。 */
    public static String formatEpochSeconds(long epochSeconds) {
        return format(Instant.ofEpochSecond(epochSeconds), BeijingTimeFormat.DATE_SECOND);
    }

    /** 将纪元秒按指定格式格式化为北京时间字符串。 */
    public static String formatEpochSeconds(long epochSeconds, BeijingTimeFormat format) {
        return format(Instant.ofEpochSecond(epochSeconds), format);
    }

    /** 按默认格式 {@link BeijingTimeFormat#DATE_SECOND} 将北京时间字符串解析为纪元毫秒。 */
    public static long toEpochMillis(String text) {
        return parseInstant(text, BeijingTimeFormat.DATE_SECOND).toEpochMilli();
    }

    /** 按指定含日期格式将北京时间字符串解析为纪元毫秒。 */
    public static long toEpochMillis(String text, BeijingTimeFormat format) {
        return parseInstant(text, format).toEpochMilli();
    }

    /** 按默认格式 {@link BeijingTimeFormat#DATE_SECOND} 将北京时间字符串解析为纪元秒。 */
    public static long toEpochSeconds(String text) {
        return parseInstant(text, BeijingTimeFormat.DATE_SECOND).getEpochSecond();
    }

    /** 按指定含日期格式将北京时间字符串解析为纪元秒。 */
    public static long toEpochSeconds(String text, BeijingTimeFormat format) {
        return parseInstant(text, format).getEpochSecond();
    }

    // ---------- 当前时间快捷入口（支持注入 Clock 单测） ----------

    /** 返回当前北京日期。 */
    public static LocalDate today() {
        return LocalDate.now(ZONE_ID);
    }

    /** 使用指定 {@link Clock} 返回北京日期。 */
    public static LocalDate today(Clock clock) {
        Objects.requireNonNull(clock, "clock must not be null");
        return toLocalDate(clock.instant());
    }

    /** 返回当前北京本地日期时间。 */
    public static LocalDateTime now() {
        return LocalDateTime.now(ZONE_ID);
    }

    /** 使用指定 {@link Clock} 返回北京本地日期时间。 */
    public static LocalDateTime now(Clock clock) {
        Objects.requireNonNull(clock, "clock must not be null");
        return toLocalDateTime(clock.instant());
    }

    /** 按默认格式 {@link BeijingTimeFormat#DATE_SECOND} 返回当前北京时间字符串。 */
    public static String nowString() {
        return nowString(BeijingTimeFormat.DATE_SECOND);
    }

    /** 按指定格式返回当前北京时间字符串。 */
    public static String nowString(BeijingTimeFormat format) {
        return format(Instant.now(), format);
    }

    /** 使用指定 {@link Clock} 按默认格式 {@link BeijingTimeFormat#DATE_SECOND} 返回北京时间字符串。 */
    public static String nowString(Clock clock) {
        return nowString(clock, BeijingTimeFormat.DATE_SECOND);
    }

    /** 使用指定 {@link Clock} 按指定格式返回北京时间字符串。 */
    public static String nowString(Clock clock, BeijingTimeFormat format) {
        Objects.requireNonNull(clock, "clock must not be null");
        return format(clock.instant(), format);
    }

    private static void requireDateCapableFormat(BeijingTimeFormat format) {
        Objects.requireNonNull(format, "format must not be null");
        if (!format.hasDate()) {
            throw new IllegalArgumentException(
                    "BeijingTimeFormat." + format.name() + " does not contain a date component and cannot be parsed to date/Instant");
        }
    }

    private static String requireNonBlankText(String text) {
        if (text == null || text.isBlank()) {
            throw new IllegalArgumentException("Beijing time text must not be blank");
        }
        return text.strip();
    }
}
