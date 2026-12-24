package cn.seedfire.kit.core.time;

import java.time.Instant;
import java.time.LocalDate;
import java.util.Objects;

/**
 * 不可变左闭右开 UTC {@link Instant} 区间：{@code [startInclusive, endExclusive)}。
 *
 * <p>专用于数据库 {@code TIMESTAMPTZ} 范围查询（{@code WHERE created_at >= :start AND created_at < :end}），
 * 规避 {@code 23:59:59.999} 精度截断与跨日边界遗漏问题。
 *
 * @since 0.5.1
 */
public record InstantRange(
        Instant startInclusive,    // 区间起点（包含，非 null）
        Instant endExclusive       // 区间终点（不包含，非 null 且不得早于 startInclusive）
) {

    public InstantRange {
        Objects.requireNonNull(startInclusive, "startInclusive must not be null");
        Objects.requireNonNull(endExclusive, "endExclusive must not be null");
        if (startInclusive.isAfter(endExclusive)) {
            throw new IllegalArgumentException(
                    "startInclusive (" + startInclusive + ") must not be after endExclusive (" + endExclusive + ")");
        }
    }

    /** 返回北京单日区间 {@code [date 00:00, (date + 1) 00:00)}。 */
    public static InstantRange ofBeijingDate(LocalDate date) {
        Objects.requireNonNull(date, "date must not be null");
        return new InstantRange(BeijingTimes.startOfDay(date), BeijingTimes.endOfDayExclusive(date));
    }

    /** 将北京闭区间日期范围 {@code [startDate, endDate]} 转换为左闭右开 {@link InstantRange}。 */
    public static InstantRange ofBeijingDates(LocalDate startDate, LocalDate endDate) {
        Objects.requireNonNull(startDate, "startDate must not be null");
        Objects.requireNonNull(endDate, "endDate must not be null");
        if (endDate.isBefore(startDate)) {
            throw new IllegalArgumentException(
                    "endDate (" + endDate + ") must not be before startDate (" + startDate + ")");
        }
        return new InstantRange(BeijingTimes.startOfDay(startDate), BeijingTimes.endOfDayExclusive(endDate));
    }

    /** 判定区间是否为空（{@code startInclusive.equals(endExclusive)}）。 */
    public boolean isEmpty() {
        return startInclusive.equals(endExclusive);
    }

    /** 判定 {@code instant} 是否落于 {@code [startInclusive, endExclusive)} 内（{@code null} 或空区间返回 {@code false}）。 */
    public boolean contains(Instant instant) {
        if (instant == null || isEmpty()) {
            return false;
        }
        return !instant.isBefore(startInclusive) && instant.isBefore(endExclusive);
    }

    /** 判定两个区间是否存在非空交集（{@code other} 为 {@code null} 或任一区间为空时返回 {@code false}）。 */
    public boolean overlaps(InstantRange other) {
        if (other == null || this.isEmpty() || other.isEmpty()) {
            return false;
        }
        return this.startInclusive.isBefore(other.endExclusive)
                && other.startInclusive.isBefore(this.endExclusive);
    }
}
