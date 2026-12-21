package cn.seedfire.kit.core.money;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.lang.reflect.Method;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

class MoneyTest {

    @Test
    void factoriesAndMajorFormattingWorkCorrectly() {
        assertThat(Money.zeroCny()).isEqualTo(Money.cnyFen(0L));
        assertThat(Money.zeroCny().zero()).isTrue();
        assertThat(Money.zeroCny().positive()).isFalse();
        assertThat(Money.zeroCny().negative()).isFalse();
        assertThat(Money.zeroCny().majorString()).isEqualTo("0.00");

        Money m1 = Money.cnyYuan("12.30");
        assertThat(m1.minorUnits()).isEqualTo(1230L);
        assertThat(m1.currency()).isEqualTo("CNY");
        assertThat(m1.majorString()).isEqualTo("12.30");
        assertThat(m1.majorBigDecimal()).isEqualByComparingTo("12.30");
        assertThat(m1.positive()).isTrue();

        Money neg = Money.cnyYuan("-0.05");
        assertThat(neg.minorUnits()).isEqualTo(-5L);
        assertThat(neg.majorString()).isEqualTo("-0.05");
        assertThat(neg.negative()).isTrue();

        assertThat(Money.ofMajor("+12.3", " usd ")).isEqualTo(Money.ofMinor(1230L, "USD"));
        assertThat(Money.ofMajor(new BigDecimal("12.300"), "CNY")).isEqualTo(Money.cnyFen(1230L));
        assertThat(Money.ofMajor(new BigDecimal("12.345"), "CNY", RoundingMode.HALF_UP))
                .isEqualTo(Money.cnyFen(1235L));
        assertThat(Money.ofMajor(new BigDecimal("12.345"), "CNY", RoundingMode.DOWN))
                .isEqualTo(Money.cnyFen(1234L));
        assertThat(Money.ofMajor(new BigDecimal("-12.345"), "CNY", RoundingMode.HALF_UP))
                .isEqualTo(Money.cnyFen(-1235L));
        assertThat(Money.ofMajor(new BigDecimal("-12.345"), "CNY", RoundingMode.DOWN))
                .isEqualTo(Money.cnyFen(-1234L));
        assertThatThrownBy(() -> Money.ofMajor(new BigDecimal("12.345"), "CNY", RoundingMode.UNNECESSARY))
                .isInstanceOf(ArithmeticException.class);
    }

    @Test
    void rejectsInvalidCurrencyScientificNotationAndExcessPrecision() {
        assertThatThrownBy(() -> Money.ofMinor(100, null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Money.ofMinor(100, "CN")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Money.ofMinor(100, "CNY1")).isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> Money.cnyYuan("1e2")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Money.cnyYuan("12.345")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Money.cnyYuan("12.300")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Money.cnyYuan(" 12.30 ")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Money.cnyYuan(".5")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Money.cnyYuan("12.")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Money.cnyYuan((String) null)).isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> Money.cnyYuan(new BigDecimal("12.345")))
                .isInstanceOf(ArithmeticException.class);
        assertThatThrownBy(() -> Money.cnyYuan(new BigDecimal("999999999999999999999")))
                .isInstanceOf(ArithmeticException.class);
    }

    @Test
    void arithmeticComparisonsAndOverflowGuardsWork() {
        Money a = Money.cnyFen(1000L);
        Money b = Money.cnyFen(250L);
        Money usd = Money.ofMinor(1000L, Money.USD);

        assertThat(a.add(b)).isEqualTo(Money.cnyFen(1250L));
        assertThat(a.subtract(b)).isEqualTo(Money.cnyFen(750L));
        assertThat(b.negate()).isEqualTo(Money.cnyFen(-250L));
        assertThat(b.negate().abs()).isEqualTo(b);
        assertThat(b.multiply(3L)).isEqualTo(Money.cnyFen(750L));
        assertThat(Money.cnyFen(1001L).multiply(new BigDecimal("0.006"), RoundingMode.HALF_UP))
                .isEqualTo(Money.cnyFen(6L));
        assertThat(Money.cnyFen(1000L).multiply(new BigDecimal("-0.1"), RoundingMode.HALF_UP))
                .isEqualTo(Money.cnyFen(-100L));

        assertThat(a.greaterThan(b)).isTrue();
        assertThat(b.lessThan(a)).isTrue();
        assertThat(a.min(b)).isEqualTo(b);
        assertThat(a.max(b)).isEqualTo(a);
        assertThat(Money.sum(Money.CNY, List.of(a, b))).isEqualTo(Money.cnyFen(1250L));
        assertThat(Money.sum(Money.CNY, List.of())).isEqualTo(Money.zeroCny());

        // Currency mismatch
        assertThatThrownBy(() -> a.add(usd)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> a.subtract(usd)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> a.compareTo(usd)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> a.min(usd)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Money.sum(Money.CNY, List.of(a, usd)))
                .isInstanceOf(IllegalArgumentException.class);

        // Overflow & null element guards
        assertThatThrownBy(() -> Money.cnyFen(Long.MAX_VALUE).add(Money.cnyFen(1L)))
                .isInstanceOf(ArithmeticException.class);
        assertThatThrownBy(() -> Money.cnyFen(Long.MIN_VALUE).subtract(Money.cnyFen(1L)))
                .isInstanceOf(ArithmeticException.class);
        assertThatThrownBy(() -> Money.sum(Money.CNY, List.of(Money.cnyFen(Long.MAX_VALUE), Money.cnyFen(1L))))
                .isInstanceOf(ArithmeticException.class);
        assertThatThrownBy(() -> Money.sum(Money.CNY, java.util.Arrays.asList(a, null)))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> Money.cnyFen(Long.MIN_VALUE).negate())
                .isInstanceOf(ArithmeticException.class);
        assertThatThrownBy(() -> Money.cnyFen(Long.MIN_VALUE).abs())
                .isInstanceOf(ArithmeticException.class);
        assertThatThrownBy(() -> Money.cnyFen(Long.MAX_VALUE).multiply(2L))
                .isInstanceOf(ArithmeticException.class);
        assertThatThrownBy(() -> Money.cnyFen(Long.MAX_VALUE).multiply(new BigDecimal("2"), RoundingMode.HALF_UP))
                .isInstanceOf(ArithmeticException.class);
    }

    @Test
    void allocateUsesLargestRemainderHandlesNegativeAmountsAndPreventsOverflow() {
        // Equal weights with remainder: tie-breaker goes to earlier indices
        List<Money> equal = Money.cnyFen(100L).allocateEqually(3);
        assertThat(equal).containsExactly(Money.cnyFen(34L), Money.cnyFen(33L), Money.cnyFen(33L));
        assertThat(Money.sum(Money.CNY, equal)).isEqualTo(Money.cnyFen(100L));

        // Different remainders: 100 * [1,2,3] / 6 => base [16,33,50] rem [4,2,0] => +1 to index 0
        List<Money> weighted = Money.cnyFen(100L).allocate(1, 2, 3);
        assertThat(weighted).containsExactly(Money.cnyFen(17L), Money.cnyFen(33L), Money.cnyFen(50L));

        // Zero weights never receive remainder
        List<Money> withZero = Money.cnyFen(101L).allocate(0, 1, 0, 1);
        assertThat(withZero).containsExactly(
                Money.cnyFen(0L), Money.cnyFen(51L), Money.cnyFen(0L), Money.cnyFen(50L));

        // Negative amount (refund / credit note): equal, unequal, and zero weights
        List<Money> negEqual = Money.cnyFen(-100L).allocateEqually(3);
        assertThat(negEqual).containsExactly(Money.cnyFen(-34L), Money.cnyFen(-33L), Money.cnyFen(-33L));
        assertThat(Money.sum(Money.CNY, negEqual)).isEqualTo(Money.cnyFen(-100L));
        List<Money> negWeighted = Money.cnyFen(-100L).allocate(0, 1, 2, 3);
        assertThat(negWeighted).containsExactly(
                Money.cnyFen(0L), Money.cnyFen(-17L), Money.cnyFen(-33L), Money.cnyFen(-50L));
        assertThat(Money.sum(Money.CNY, negWeighted)).isEqualTo(Money.cnyFen(-100L));

        // Long.MIN_VALUE boundary
        List<Money> minSplit = Money.cnyFen(Long.MIN_VALUE).allocateEqually(2);
        assertThat(Money.sum(Money.CNY, minSplit)).isEqualTo(Money.cnyFen(Long.MIN_VALUE));
        assertThat(Money.cnyFen(Long.MIN_VALUE).allocate(1)).containsExactly(Money.cnyFen(Long.MIN_VALUE));

        // Huge amount * huge weight would overflow long, must succeed via BigInteger
        long hugeWeight = Long.MAX_VALUE / 2;
        List<Money> huge = Money.cnyFen(1_000_000_000_000L).allocate(hugeWeight, hugeWeight, hugeWeight);
        assertThat(Money.sum(Money.CNY, huge)).isEqualTo(Money.cnyFen(1_000_000_000_000L));
        assertThat(huge).containsExactly(
                Money.cnyFen(333_333_333_334L),
                Money.cnyFen(333_333_333_333L),
                Money.cnyFen(333_333_333_333L));

        // Zero amount
        assertThat(Money.zeroCny().allocate(1, 2)).containsExactly(Money.zeroCny(), Money.zeroCny());

        // Invalid weights
        assertThatThrownBy(() -> Money.cnyFen(100L).allocate()).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Money.cnyFen(100L).allocate(0, 0)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Money.cnyFen(100L).allocate(1, -1)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Money.cnyFen(100L).allocateEqually(0)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void exposesNoJavaBeanGettersThatPolluteJsonSerialization() {
        var beanAccessors = Arrays.stream(Money.class.getDeclaredMethods())
                .map(Method::getName)
                .filter(name -> name.matches("^(get|is)[A-Z].*"))
                .toList();
        assertThat(beanAccessors).isEmpty();
    }
}
