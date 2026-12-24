package cn.seedfire.kit.core.time;

import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.format.ResolverStyle;
import java.util.Locale;

/**
 * 预编译、线程安全的北京时间（{@code Asia/Shanghai}）常用日期时间格式枚举。
 *
 * <p>所有格式统一使用 {@code Locale.ROOT}、{@code uuuu} 历法年份与 {@link ResolverStyle#STRICT} 严格日历校验，
 * 直接拒绝 {@code 2026-02-30} 等非法日期。
 *
 * @since 0.5.1
 */
public enum BeijingTimeFormat {

    DATE("uuuu-MM-dd", true, false),                           // 账单日、查询入参、报表日期（2026-12-24）
    DATE_MINUTE("uuuu-MM-dd HH:mm", true, true),               // 精简展示时间（2026-12-24 17:20）
    DATE_SECOND("uuuu-MM-dd HH:mm:ss", true, true),            // 默认日志、接口展示、后台列表（2026-12-24 17:20:30）
    DATE_MILLIS("uuuu-MM-dd HH:mm:ss.SSS", true, true),        // 高精度排障日志、审计对比（2026-12-24 17:20:30.123）
    COMPACT_DATE("uuuuMMdd", true, false),                     // 对账批次、分区键、目录名（20261224）
    COMPACT_SECOND("uuuuMMddHHmmss", true, true),              // 业务单号前缀、导出文件名（20261224172030）
    TIME_SECOND("HH:mm:ss", false, true);                      // 当日时刻展示，不含日期，禁止用于 Instant/LocalDate 解析

    private final String pattern;                  // 原始 DateTimeFormatter 模式串
    private final boolean hasDate;                 // 是否包含完整日期段
    private final boolean hasTime;                 // 是否包含时刻段
    private final DateTimeFormatter formatter;     // 预编译不可变、绑定北京时区的严格格式化器

    BeijingTimeFormat(String pattern, boolean hasDate, boolean hasTime) {
        this.pattern = pattern;
        this.hasDate = hasDate;
        this.hasTime = hasTime;
        this.formatter = DateTimeFormatter.ofPattern(pattern, Locale.ROOT)
                .withResolverStyle(ResolverStyle.STRICT)
                .withZone(ZoneId.of("Asia/Shanghai"));
    }

    /** 返回模式字符串。 */
    public String pattern() {
        return pattern;
    }

    /** 返回预编译、线程安全且已绑定 {@code Asia/Shanghai} 与 {@link ResolverStyle#STRICT} 的格式化器。 */
    public DateTimeFormatter formatter() {
        return formatter;
    }

    /** 返回该格式是否包含完整日期部分（仅含日期的格式可用于 {@code parseInstant}/{@code parseLocalDate}）。 */
    public boolean hasDate() {
        return hasDate;
    }

    /** 返回该格式是否包含时刻部分。 */
    public boolean hasTime() {
        return hasTime;
    }
}
