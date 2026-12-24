package cn.seedfire.kit.core.time;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@link BeijingTimes} 与 {@link BeijingTimeFormat} 单元测试。
 */
class BeijingTimesTest {

    @Test
    @DisplayName("Instant 与多种北京时间格式往返精确（含跨日零点与闰年）")
    void formatAndParseRoundTrip() {
        Instant midnightUtc = Instant.parse("2026-12-23T16:00:00Z");
        assertThat(BeijingTimes.format(midnightUtc)).isEqualTo("2026-12-24 00:00:00");
        assertThat(BeijingTimes.parseInstant("2026-12-24 00:00:00")).isEqualTo(midnightUtc);
        assertThat(BeijingTimes.parseInstant("  2026-12-24 00:00:00  ")).isEqualTo(midnightUtc);
        assertThat(BeijingTimes.parseInstant("2026-12-24", BeijingTimeFormat.DATE)).isEqualTo(midnightUtc);
        assertThat(BeijingTimes.parseInstant("20261224", BeijingTimeFormat.COMPACT_DATE)).isEqualTo(midnightUtc);

        Instant sample = Instant.parse("2026-12-24T09:20:30.123Z");
        assertThat(BeijingTimes.format(sample, BeijingTimeFormat.DATE)).isEqualTo("2026-12-24");
        assertThat(BeijingTimes.format(sample, BeijingTimeFormat.DATE_MINUTE)).isEqualTo("2026-12-24 17:20");
        assertThat(BeijingTimes.format(sample, BeijingTimeFormat.DATE_SECOND)).isEqualTo("2026-12-24 17:20:30");
        assertThat(BeijingTimes.format(sample, BeijingTimeFormat.DATE_MILLIS)).isEqualTo("2026-12-24 17:20:30.123");
        assertThat(BeijingTimes.format(sample, BeijingTimeFormat.COMPACT_DATE)).isEqualTo("20261224");
        assertThat(BeijingTimes.format(sample, BeijingTimeFormat.COMPACT_SECOND)).isEqualTo("20261224172030");
        assertThat(BeijingTimes.format(sample, BeijingTimeFormat.TIME_SECOND)).isEqualTo("17:20:30");
        assertThat(BeijingTimes.parseInstant("2026-12-24 17:20:30.123", BeijingTimeFormat.DATE_MILLIS)).isEqualTo(sample);
        assertThat(BeijingTimes.parseInstant("20261224172030", BeijingTimeFormat.COMPACT_SECOND))
                .isEqualTo(Instant.parse("2026-12-24T09:20:30Z"));

        // 闰年 2024-02-29 往返精确
        Instant leapDay = BeijingTimes.parseInstant("2024-02-29 23:59:59");
        assertThat(leapDay).isEqualTo(Instant.parse("2024-02-29T15:59:59Z"));
        assertThat(BeijingTimes.format(leapDay)).isEqualTo("2024-02-29 23:59:59");
    }

    @Test
    @DisplayName("STRICT 严格校验拒绝非法日期且统一包装为 IllegalArgumentException")
    void strictParsingAndUnifiedException() {
        assertThatThrownBy(() -> BeijingTimes.parseInstant("2026-02-30 10:00:00"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasCauseInstanceOf(DateTimeParseException.class);
        assertThatThrownBy(() -> BeijingTimes.parseInstant("2025-02-29", BeijingTimeFormat.DATE))
                .isInstanceOf(IllegalArgumentException.class)
                .hasCauseInstanceOf(DateTimeParseException.class);
        assertThatThrownBy(() -> BeijingTimes.parseInstant("   "))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> BeijingTimes.parseInstant(null))
                .isInstanceOf(IllegalArgumentException.class);

        // TIME_SECOND 不含日期，视为编程错误统一抛 IllegalArgumentException
        assertThatThrownBy(() -> BeijingTimes.parseInstant("17:20:30", BeijingTimeFormat.TIME_SECOND))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> BeijingTimes.parseInstantOrNull("17:20:30", BeijingTimeFormat.TIME_SECOND))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> BeijingTimes.parseInstantOrNull(null, BeijingTimeFormat.TIME_SECOND))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> BeijingTimes.parseLocalDate("17:20:30", BeijingTimeFormat.TIME_SECOND))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> BeijingTimes.parseLocalDateOrNull("17:20:30", BeijingTimeFormat.TIME_SECOND))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("自定义 DateTimeFormatter 自动绑定北京时区并兼容纯日期与带时间格式")
    void customFormatterBinding() {
        DateTimeFormatter slashDateTime = DateTimeFormatter.ofPattern("uuuu/MM/dd HH:mm");
        DateTimeFormatter slashDateOnly = DateTimeFormatter.ofPattern("uuuu/MM/dd");
        DateTimeFormatter timeOnly = DateTimeFormatter.ofPattern("HH:mm");

        Instant parsedDateTime = BeijingTimes.parseInstant("2026/12/24 08:30", slashDateTime);
        assertThat(parsedDateTime).isEqualTo(Instant.parse("2026-12-24T00:30:00Z"));
        assertThat(BeijingTimes.format(parsedDateTime, slashDateTime)).isEqualTo("2026/12/24 08:30");

        Instant parsedDateOnly = BeijingTimes.parseInstant("2026/12/24", slashDateOnly);
        assertThat(parsedDateOnly).isEqualTo(Instant.parse("2026-12-23T16:00:00Z"));

        assertThatThrownBy(() -> BeijingTimes.parseInstant("08:30", timeOnly))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("显式容错解析与 LocalDate 解析")
    void lenientParsingAndLocalDate() {
        assertThat(BeijingTimes.parseInstantOrNull("2026-12-24 00:00:00"))
                .isEqualTo(Instant.parse("2026-12-23T16:00:00Z"));
        assertThat(BeijingTimes.parseInstantOrNull("2026-02-30 00:00:00")).isNull();
        assertThat(BeijingTimes.parseInstantOrNull("  ")).isNull();
        assertThat(BeijingTimes.parseInstantOrNull(null)).isNull();

        assertThat(BeijingTimes.parseLocalDate("2026-12-24")).isEqualTo(LocalDate.of(2026, 12, 24));
        assertThat(BeijingTimes.parseLocalDate("20261224", BeijingTimeFormat.COMPACT_DATE))
                .isEqualTo(LocalDate.of(2026, 12, 24));
        assertThat(BeijingTimes.parseLocalDateOrNull("2026-12-24")).isEqualTo(LocalDate.of(2026, 12, 24));
        assertThat(BeijingTimes.parseLocalDateOrNull("2026-12-24 17:20:30", BeijingTimeFormat.DATE_SECOND))
                .isEqualTo(LocalDate.of(2026, 12, 24));
        assertThat(BeijingTimes.parseLocalDateOrNull("2026-02-30")).isNull();
        assertThat(BeijingTimes.parseLocalDateOrNull("")).isNull();
    }

    @Test
    @DisplayName("long 毫秒与秒显式互转往返无误差")
    void epochMillisAndSecondsRoundTrip() {
        Instant sampleMillis = Instant.parse("2026-12-24T09:20:30.456Z");
        long millis = sampleMillis.toEpochMilli();
        long seconds = sampleMillis.getEpochSecond();

        assertThat(BeijingTimes.formatEpochMillis(millis)).isEqualTo("2026-12-24 17:20:30");
        assertThat(BeijingTimes.formatEpochMillis(millis, BeijingTimeFormat.DATE_MILLIS))
                .isEqualTo("2026-12-24 17:20:30.456");
        assertThat(BeijingTimes.toEpochMillis("2026-12-24 17:20:30.456", BeijingTimeFormat.DATE_MILLIS))
                .isEqualTo(millis);
        assertThat(BeijingTimes.toEpochMillis("2026-12-24 17:20:30"))
                .isEqualTo(Instant.parse("2026-12-24T09:20:30Z").toEpochMilli());

        assertThat(BeijingTimes.formatEpochSeconds(seconds)).isEqualTo("2026-12-24 17:20:30");
        assertThat(BeijingTimes.formatEpochSeconds(seconds, BeijingTimeFormat.COMPACT_SECOND))
                .isEqualTo("20261224172030");
        assertThat(BeijingTimes.toEpochSeconds("2026-12-24 17:20:30")).isEqualTo(seconds);
        assertThat(BeijingTimes.toEpochSeconds("20261224172030", BeijingTimeFormat.COMPACT_SECOND))
                .isEqualTo(seconds);
    }

    @Test
    @DisplayName("本地类型转换、Clock 重载与空值契约")
    void localConversionsClockAndNullContracts() {
        Clock fixedClock = Clock.fixed(Instant.parse("2026-12-23T16:05:06Z"), ZoneOffset.UTC);
        assertThat(BeijingTimes.today(fixedClock)).isEqualTo(LocalDate.of(2026, 12, 24));
        assertThat(BeijingTimes.now(fixedClock)).isEqualTo(LocalDateTime.of(2026, 12, 24, 0, 5, 6));
        assertThat(BeijingTimes.nowString(fixedClock)).isEqualTo("2026-12-24 00:05:06");
        assertThat(BeijingTimes.nowString(fixedClock, BeijingTimeFormat.COMPACT_SECOND)).isEqualTo("20261224000506");

        LocalDate date = LocalDate.of(2026, 12, 24);
        assertThat(BeijingTimes.startOfDay(date)).isEqualTo(Instant.parse("2026-12-23T16:00:00Z"));
        assertThat(BeijingTimes.endOfDayExclusive(date)).isEqualTo(Instant.parse("2026-12-24T16:00:00Z"));
        assertThat(BeijingTimes.toInstant(LocalDateTime.of(2026, 12, 24, 0, 0, 0)))
                .isEqualTo(Instant.parse("2026-12-23T16:00:00Z"));
        assertThat(BeijingTimes.toZonedDateTime(Instant.parse("2026-12-23T16:00:00Z")).getZone())
                .isEqualTo(BeijingTimes.ZONE_ID);

        assertThat(BeijingTimes.format(null)).isNull();
        assertThat(BeijingTimes.format(null, BeijingTimeFormat.DATE)).isNull();
        assertThat(BeijingTimes.format(null, DateTimeFormatter.ISO_LOCAL_DATE)).isNull();
        assertThat(BeijingTimes.toLocalDate(null)).isNull();
        assertThat(BeijingTimes.toLocalDateTime(null)).isNull();
        assertThat(BeijingTimes.toZonedDateTime(null)).isNull();
        assertThat(BeijingTimes.toInstant(null)).isNull();
        assertThat(BeijingTimes.startOfDay(null)).isNull();
        assertThat(BeijingTimes.endOfDayExclusive(null)).isNull();

        assertThatThrownBy(() -> BeijingTimes.format(Instant.now(), (BeijingTimeFormat) null))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> BeijingTimes.format(Instant.now(), (DateTimeFormatter) null))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> BeijingTimes.parseInstant("2026-12-24", (BeijingTimeFormat) null))
                .isInstanceOf(NullPointerException.class);
    }
}
