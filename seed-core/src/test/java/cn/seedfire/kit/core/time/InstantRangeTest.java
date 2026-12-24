package cn.seedfire.kit.core.time;

import java.time.Instant;
import java.time.LocalDate;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@link InstantRange} 单元测试。
 */
class InstantRangeTest {

    @Test
    @DisplayName("北京单日与多日区间生成左闭右开 UTC Instant 范围")
    void beijingDateRanges() {
        InstantRange singleDay = InstantRange.ofBeijingDate(LocalDate.of(2026, 12, 24));
        assertThat(singleDay.startInclusive()).isEqualTo(Instant.parse("2026-12-23T16:00:00Z"));
        assertThat(singleDay.endExclusive()).isEqualTo(Instant.parse("2026-12-24T16:00:00Z"));
        assertThat(singleDay.isEmpty()).isFalse();

        assertThat(singleDay.contains(singleDay.startInclusive())).isTrue();
        assertThat(singleDay.contains(singleDay.endExclusive().minusNanos(1))).isTrue();
        assertThat(singleDay.contains(singleDay.endExclusive())).isFalse();
        assertThat(singleDay.contains(singleDay.startInclusive().minusNanos(1))).isFalse();
        assertThat(singleDay.contains(null)).isFalse();

        InstantRange threeDays = InstantRange.ofBeijingDates(LocalDate.of(2026, 12, 24), LocalDate.of(2026, 12, 26));
        assertThat(threeDays.startInclusive()).isEqualTo(Instant.parse("2026-12-23T16:00:00Z"));
        assertThat(threeDays.endExclusive()).isEqualTo(Instant.parse("2026-12-26T16:00:00Z"));

        InstantRange sameDay = InstantRange.ofBeijingDates(LocalDate.of(2026, 12, 24), LocalDate.of(2026, 12, 24));
        assertThat(sameDay).isEqualTo(singleDay);
    }

    @Test
    @DisplayName("相邻不重叠、重叠与空区间边界判定")
    void overlapsAndEmptyRangeSemantics() {
        Instant t1 = Instant.parse("2026-12-24T00:00:00Z");
        Instant t2 = Instant.parse("2026-12-24T01:00:00Z");
        Instant t3 = Instant.parse("2026-12-24T02:00:00Z");

        InstantRange first = new InstantRange(t1, t2);
        InstantRange adjacent = new InstantRange(t2, t3);
        InstantRange overlapping = new InstantRange(t1.plusSeconds(60), t3);

        assertThat(first.overlaps(adjacent)).isFalse();
        assertThat(adjacent.overlaps(first)).isFalse();
        assertThat(first.overlaps(overlapping)).isTrue();
        assertThat(overlapping.overlaps(first)).isTrue();
        assertThat(first.overlaps(null)).isFalse();

        // 空区间 [t2, t2) 不包含任何时刻，且与包裹它的 [t1, t3) 严格无交集
        InstantRange empty = new InstantRange(t2, t2);
        InstantRange outer = new InstantRange(t1, t3);
        assertThat(empty.isEmpty()).isTrue();
        assertThat(empty.contains(t2)).isFalse();
        assertThat(empty.overlaps(outer)).isFalse();
        assertThat(outer.overlaps(empty)).isFalse();
        assertThat(empty.overlaps(empty)).isFalse();
    }

    @Test
    @DisplayName("空值与起止倒置校验")
    void validationContracts() {
        Instant t1 = Instant.parse("2026-12-24T00:00:00Z");
        Instant t2 = Instant.parse("2026-12-24T01:00:00Z");

        assertThatThrownBy(() -> new InstantRange(null, t2)).isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> new InstantRange(t1, null)).isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> new InstantRange(t2, t1)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> InstantRange.ofBeijingDate(null)).isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> InstantRange.ofBeijingDates(LocalDate.of(2026, 12, 25), LocalDate.of(2026, 12, 24)))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
