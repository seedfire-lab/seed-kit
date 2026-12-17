package cn.seedfire.kit.core.id;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Random;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@link Ulid} 单元测试。
 */
class UlidTest {

    @Test
    @DisplayName("长度为 26 且使用 Crockford Base32 字符集")
    void format() {
        String ulid = Ulid.next();
        assertThat(ulid).hasSize(26).matches("[0-9A-HJKMNP-TV-Z]{26}");
        assertThat(Ulid.isValid(ulid)).isTrue();
    }

    @Test
    @DisplayName("官方已知向量（Known-Answer Test）精确验证位打包与时间戳还原")
    void knownAnswerVector() {
        long timestamp = 1_469_922_850_259L;
        byte[] randomness = new byte[]{
                (byte) 0xD6, (byte) 0x76, (byte) 0x4C, (byte) 0x61, (byte) 0xEF,
                (byte) 0xB9, (byte) 0x93, (byte) 0x02, (byte) 0xBD, (byte) 0x5B
        };
        String encoded = Ulid.encode(timestamp, randomness);

        assertThat(encoded).isEqualTo("01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assertThat(Ulid.extractTimestamp(encoded)).isEqualTo(timestamp);
        assertThat(Ulid.extractInstant(encoded)).isEqualTo(Instant.ofEpochMilli(timestamp));
    }

    @Test
    @DisplayName("时间前缀单调递增，可按字典序排序并精确还原时间戳")
    void monotonicPrefixAndTimestampExtraction() {
        byte[] randomness = new byte[10];
        long t1 = 1_700_000_000_000L;
        long t2 = 1_800_000_000_000L;
        String earlier = Ulid.encode(t1, randomness);
        String later = Ulid.encode(t2, randomness);

        assertThat(earlier.substring(0, 10)).isLessThan(later.substring(0, 10));
        assertThat(earlier).isLessThan(later);
        assertThat(Ulid.extractTimestamp(earlier)).isEqualTo(t1);
        assertThat(Ulid.extractTimestamp(later)).isEqualTo(t2);
    }

    @Test
    @DisplayName("支持注入 Clock 与 Random 实现可重复生成")
    void deterministicWithClockAndRandom() {
        Clock fixed = Clock.fixed(Instant.ofEpochMilli(1_735_689_600_000L), ZoneOffset.UTC);
        String a = Ulid.next(fixed, new Random(42L));
        String b = Ulid.next(fixed, new Random(42L));
        assertThat(a).isEqualTo(b);
        assertThat(Ulid.extractTimestamp(a)).isEqualTo(1_735_689_600_000L);
    }

    @Test
    @DisplayName("两次默认生成不重复")
    void uniqueness() {
        assertThat(Ulid.next()).isNotEqualTo(Ulid.next());
    }

    @Test
    @DisplayName("isValid 与边界值校验")
    void validationAndBoundaries() {
        assertThat(Ulid.isValid(null)).isFalse();
        assertThat(Ulid.isValid("")).isFalse();
        assertThat(Ulid.isValid("01ARZ3NDEKTSV4RRFFQ69G5FA")).isFalse();
        assertThat(Ulid.isValid("01ARZ3NDEKTSV4RRFFQ69G5FAI")).isFalse();
        assertThat(Ulid.isValid("01ARZ3NDEKTSV4RRFFQ69G5FAL")).isFalse();
        assertThat(Ulid.isValid("01ARZ3NDEKTSV4RRFFQ69G5FAO")).isFalse();
        assertThat(Ulid.isValid("01ARZ3NDEKTSV4RRFFQ69G5FAU")).isFalse();
        assertThat(Ulid.isValid("80000000000000000000000000")).isFalse();

        String min = Ulid.encode(0L, new byte[10]);
        String max = Ulid.encode(Ulid.MAX_TIMESTAMP, new byte[10]);
        assertThat(Ulid.extractTimestamp(min)).isEqualTo(0L);
        assertThat(Ulid.extractTimestamp(max)).isEqualTo(Ulid.MAX_TIMESTAMP);

        assertThatThrownBy(() -> Ulid.encode(-1L, new byte[10]))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Ulid.encode(Ulid.MAX_TIMESTAMP + 1L, new byte[10]))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Ulid.extractTimestamp("invalid"))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
