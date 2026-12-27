package cn.seedfire.kit.core.money;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * 面向支付与财务结算的不可变金额值对象（纯 JDK 零依赖）。
 *
 * <p><b>核心契约</b>：
 * <ul>
 *   <li>底层存储与账面加减乘永远基于最小货币单位（{@code long minorUnits}，即「分」），从编译期严禁 {@code double} 构造；</li>
 *   <li><b>小数位边界</b>：本类统一按 {@value #SCALE} 位小数（100 分 = 1 元）语义处理，适用于 CNY、USD、EUR、HKD、GBP 等主流两位数币种，
 *       <b>禁止用于 JPY、KRW 等 0 位小数或 3 位小数币种</b>；</li>
 *   <li>费率、折扣与税额计算通过 {@link BigDecimal} 过渡并强制显式 {@link RoundingMode}；</li>
 *   <li>拆单分摊（{@link #allocate(long...)}）内部采用 {@link BigInteger} 防溢出，支持负金额（退款/红字冲销）与确定性最大余数法；</li>
 *   <li><b>生态分层约定</b>：数据库列与外部 HTTP DTO 一律使用扁平基本类型并带单位后缀（如 {@code amount_fen} / {@code amountFen}），
 *       领域服务、对账与结算逻辑统一转换为 {@link Money} 执行运算。</li>
 * </ul>
 *
 * <p>所有判断与格式化辅助方法均不以 {@code get}/{@code is} 开头，防止 JSON 序列化产生多余字段。
 */
public record Money(
        long minorUnits,    // 最小货币单位金额（分），可为正、零或负
        String currency     // 3 位大写 ISO-4217 币种代码（如 CNY、USD）
) implements Comparable<Money> {

    /** 统一小数位数（100 分 = 1 元）。 */
    public static final int SCALE = 2;

    /** 人民币 ISO-4217 币种代码。 */
    public static final String CNY = "CNY";

    /** 美元 ISO-4217 币种代码。 */
    public static final String USD = "USD";

    private static final Pattern CURRENCY_PATTERN = Pattern.compile("^[A-Z]{3}$");                          // ISO-4217 三位币种校验正则
    private static final Pattern MAJOR_AMOUNT_PATTERN = Pattern.compile("^[+-]?\\d+(?:\\.\\d{1,2})?$");     // 严格十进制主单位金额正则

    public Money {
        currency = normalizeCurrency(currency);
    }

    // ---------- 构造工厂 ----------

    /** 按「分」构造人民币金额。 */
    public static Money cnyFen(long fen) {
        return new Money(fen, CNY);
    }

    /** 按严格十进制「元」字符串构造人民币金额（最多 2 位小数，拒绝科学计数法）。 */
    public static Money cnyYuan(String yuan) {
        return ofMajor(yuan, CNY);
    }

    /** 按无损 {@link BigDecimal}「元」构造人民币金额（存在非零 3 位及以上小数或溢出时抛异常）。 */
    public static Money cnyYuan(BigDecimal yuan) {
        return ofMajor(yuan, CNY);
    }

    /** 返回 0 分人民币。 */
    public static Money zeroCny() {
        return new Money(0L, CNY);
    }

    /** 按最小货币单位（分）与指定币种构造金额。 */
    public static Money ofMinor(long minorUnits, String currency) {
        return new Money(minorUnits, currency);
    }

    /** 返回指定币种的零金额。 */
    public static Money zero(String currency) {
        return new Money(0L, currency);
    }

    /**
     * 按严格十进制主单位字符串（元）构造金额。
     *
     * <p>仅接受符合 {@code ^[+-]?\d+(?:\.\d{1,2})?$} 的字符串，拒绝空白、科学计数法（如 {@code 1e2}）
     * 与超过 2 位小数的输入；超出 {@code long} 范围时抛出 {@link ArithmeticException}。
     *
     * @param majorAmount 十进制主单位字符串（最多 2 位小数）
     * @param currency    3 位 ISO-4217 币种代码
     * @return 金额值对象
     */
    public static Money ofMajor(String majorAmount, String currency) {
        if (majorAmount == null || !MAJOR_AMOUNT_PATTERN.matcher(majorAmount).matches()) {
            throw new IllegalArgumentException(
                    "Invalid major amount format (expected up to 2 decimal places): " + majorAmount);
        }
        var normalizedCurrency = normalizeCurrency(currency);
        long minor = new BigDecimal(majorAmount).movePointRight(SCALE).longValueExact();
        return new Money(minor, normalizedCurrency);
    }

    /**
     * 按无损 {@link BigDecimal} 主单位（元）构造金额。
     *
     * <p>允许末尾零（如 {@code 12.300}），若存在非零 3 位及以上小数或超出 {@code long} 范围则抛出 {@link ArithmeticException}。
     */
    public static Money ofMajor(BigDecimal majorAmount, String currency) {
        Objects.requireNonNull(majorAmount, "majorAmount must not be null");
        var normalizedCurrency = normalizeCurrency(currency);
        long minor = majorAmount.movePointRight(SCALE).longValueExact();
        return new Money(minor, normalizedCurrency);
    }

    /** 按显式舍入策略将 {@link BigDecimal} 主单位（元）收敛为最小单位金额（适用于单价 × 用量落账）。 */
    public static Money ofMajor(BigDecimal majorAmount, String currency, RoundingMode roundingMode) {
        Objects.requireNonNull(majorAmount, "majorAmount must not be null");
        Objects.requireNonNull(roundingMode, "roundingMode must not be null");
        var normalizedCurrency = normalizeCurrency(currency);
        long minor = majorAmount.setScale(SCALE, roundingMode).movePointRight(SCALE).longValueExact();
        return new Money(minor, normalizedCurrency);
    }

    /** 汇总同币种金额集合（空集合返回该币种零金额，使用溢出检查加法）。 */
    public static Money sum(String currency, Collection<Money> amounts) {
        var normalizedCurrency = normalizeCurrency(currency);
        Objects.requireNonNull(amounts, "amounts must not be null");
        long totalMinorUnits = 0L;
        for (Money amount : amounts) {
            Objects.requireNonNull(amount, "amount element must not be null");
            if (!normalizedCurrency.equals(amount.currency)) {
                throw new IllegalArgumentException(
                        "Currency mismatch: expected " + normalizedCurrency + " but got " + amount.currency);
            }
            totalMinorUnits = Math.addExact(totalMinorUnits, amount.minorUnits);
        }
        return new Money(totalMinorUnits, normalizedCurrency);
    }

    // ---------- 四则与分摊运算 ----------

    /** 同币种安全加法（溢出抛出 {@link ArithmeticException}）。 */
    public Money add(Money other) {
        requireSameCurrency(other);
        return new Money(Math.addExact(this.minorUnits, other.minorUnits), this.currency);
    }

    /** 同币种安全减法（溢出抛出 {@link ArithmeticException}）。 */
    public Money subtract(Money other) {
        requireSameCurrency(other);
        return new Money(Math.subtractExact(this.minorUnits, other.minorUnits), this.currency);
    }

    /** 安全取反（{@link Long#MIN_VALUE} 溢出抛出 {@link ArithmeticException}）。 */
    public Money negate() {
        return new Money(Math.negateExact(this.minorUnits), this.currency);
    }

    /** 安全绝对值（{@link Long#MIN_VALUE} 溢出抛出 {@link ArithmeticException}）。 */
    public Money abs() {
        return this.minorUnits < 0 ? negate() : this;
    }

    /** 安全整数倍乘法（溢出抛出 {@link ArithmeticException}）。 */
    public Money multiply(long factor) {
        return new Money(Math.multiplyExact(this.minorUnits, factor), this.currency);
    }

    /** 按费率/折扣/税率乘算并按指定 {@link RoundingMode} 收敛至分（溢出抛出 {@link ArithmeticException}）。 */
    public Money multiply(BigDecimal rate, RoundingMode roundingMode) {
        Objects.requireNonNull(rate, "rate must not be null");
        Objects.requireNonNull(roundingMode, "roundingMode must not be null");
        long scaledMinorUnits = BigDecimal.valueOf(this.minorUnits)
                .multiply(rate)
                .setScale(0, roundingMode)
                .longValueExact();
        return new Money(scaledMinorUnits, this.currency);
    }

    /**
     * 按权重比例分摊金额（确定性最大余数法，保证分摊总和严格等于当前金额、零 1 分钱丢失）。
     *
     * <p><b>边界约定</b>：
     * <ul>
     *   <li>要求至少 1 个权重、各权重均 {@code >= 0} 且总权重 {@code > 0}；</li>
     *   <li>内部使用 {@link BigInteger} 执行乘除与求和，杜绝大额金额或大权重导致的 {@code long} 溢出；</li>
     *   <li>完整支持负金额分摊（如退款拆单、红字冲销）：按绝对值分摊后恢复符号；</li>
     *   <li>平局规则：余数相同时按权重数组索引升序优先分配，权重为 {@code 0} 的项恒分得 {@code 0}。</li>
     * </ul>
     *
     * @param weights 各项分摊权重（非空、全非负且总和大于 0）
     * @return 与权重等长的不可变分摊金额列表
     */
    public List<Money> allocate(long... weights) {
        BigInteger totalWeight = validateAllocationWeights(weights);
        if (this.minorUnits == 0L) {
            return zeroShares(weights.length);
        }

        // 先按绝对值做整数商分摊，收集正权重项余数
        boolean negativeAmount = this.minorUnits < 0L;
        BigInteger absAmount = BigInteger.valueOf(this.minorUnits).abs();
        var shares = new BigInteger[weights.length];
        var remainders = new BigInteger[weights.length];
        List<Integer> positiveIndices = new ArrayList<>(weights.length);
        BigInteger distributed = BigInteger.ZERO;

        for (int i = 0; i < weights.length; i++) {
            if (weights[i] == 0L) {
                shares[i] = BigInteger.ZERO;
                remainders[i] = BigInteger.ZERO;
            } else {
                BigInteger[] quotientAndRemainder = absAmount
                        .multiply(BigInteger.valueOf(weights[i]))
                        .divideAndRemainder(totalWeight);
                shares[i] = quotientAndRemainder[0];
                remainders[i] = quotientAndRemainder[1];
                distributed = distributed.add(quotientAndRemainder[0]);
                positiveIndices.add(i);
            }
        }

        // 按最大余数法分配尾差，余数相同按索引升序确定性分配
        int leftoverMinorUnits = absAmount.subtract(distributed).intValueExact();
        distributeLeftoverByRemainder(shares, remainders, positiveIndices, leftoverMinorUnits);

        // 还原符号并封装为不可变金额列表
        return toSignedMoneyList(shares, negativeAmount);
    }

    /** 将当前金额均分为 {@code parts} 份（等价于全 {@code 1} 权重的 {@link #allocate(long...)}）。 */
    public List<Money> allocateEqually(int parts) {
        if (parts <= 0) {
            throw new IllegalArgumentException("parts must be positive: " + parts);
        }
        long[] equalWeights = new long[parts];
        Arrays.fill(equalWeights, 1L);
        return allocate(equalWeights);
    }

    // ---------- 比较与展示 ----------

    /** 返回两个同币种金额中的较小值。 */
    public Money min(Money other) {
        return compareTo(other) <= 0 ? this : other;
    }

    /** 返回两个同币种金额中的较大值。 */
    public Money max(Money other) {
        return compareTo(other) >= 0 ? this : other;
    }

    /** 同币种比较大小（异币种强制抛出 {@link IllegalArgumentException}）。 */
    @Override
    public int compareTo(Money other) {
        requireSameCurrency(other);
        return Long.compare(this.minorUnits, other.minorUnits);
    }

    /** 是否为零金额。 */
    public boolean zero() {
        return this.minorUnits == 0L;
    }

    /** 是否严格大于零。 */
    public boolean positive() {
        return this.minorUnits > 0L;
    }

    /** 是否严格小于零。 */
    public boolean negative() {
        return this.minorUnits < 0L;
    }

    /** 是否严格大于另一同币种金额。 */
    public boolean greaterThan(Money other) {
        return compareTo(other) > 0;
    }

    /** 是否严格小于另一同币种金额。 */
    public boolean lessThan(Money other) {
        return compareTo(other) < 0;
    }

    /** 返回固定 2 位小数的主单位字符串（如 {@code 1230} → {@code "12.30"}，{@code -5} → {@code "-0.05"}）。 */
    public String majorString() {
        return majorBigDecimal().toPlainString();
    }

    /** 返回精确主单位 {@link BigDecimal}（固定 scale=2）。 */
    public BigDecimal majorBigDecimal() {
        return BigDecimal.valueOf(this.minorUnits, SCALE);
    }

    // ---------- 内部校验与分摊辅助 ----------

    private void requireSameCurrency(Money other) {
        Objects.requireNonNull(other, "other money must not be null");
        if (!this.currency.equals(other.currency)) {
            throw new IllegalArgumentException(
                    "Currency mismatch: " + this.currency + " vs " + other.currency);
        }
    }

    private List<Money> zeroShares(int count) {
        List<Money> zeroList = new ArrayList<>(count);
        var zeroMoney = zero(this.currency);
        for (int i = 0; i < count; i++) {
            zeroList.add(zeroMoney);
        }
        return Collections.unmodifiableList(zeroList);
    }

    private List<Money> toSignedMoneyList(BigInteger[] shares, boolean negativeAmount) {
        List<Money> allocatedList = new ArrayList<>(shares.length);
        for (BigInteger share : shares) {
            long signedMinorUnits = negativeAmount ? share.negate().longValueExact() : share.longValueExact();
            allocatedList.add(new Money(signedMinorUnits, this.currency));
        }
        return Collections.unmodifiableList(allocatedList);
    }

    private static BigInteger validateAllocationWeights(long[] weights) {
        if (weights == null || weights.length == 0) {
            throw new IllegalArgumentException("weights must not be empty");
        }
        BigInteger totalWeight = BigInteger.ZERO;
        for (long weight : weights) {
            if (weight < 0) {
                throw new IllegalArgumentException("weight must not be negative: " + weight);
            }
            totalWeight = totalWeight.add(BigInteger.valueOf(weight));
        }
        if (totalWeight.signum() <= 0) {
            throw new IllegalArgumentException("total weight must be positive");
        }
        return totalWeight;
    }

    private static void distributeLeftoverByRemainder(BigInteger[] shares,
                                                      BigInteger[] remainders,
                                                      List<Integer> positiveIndices,
                                                      int leftoverMinorUnits) {
        if (leftoverMinorUnits <= 0) {
            return;
        }
        positiveIndices.sort((leftIndex, rightIndex) -> {
            int remainderOrder = remainders[rightIndex].compareTo(remainders[leftIndex]);
            return remainderOrder != 0 ? remainderOrder : Integer.compare(leftIndex, rightIndex);
        });
        for (int i = 0; i < leftoverMinorUnits; i++) {
            int targetIndex = positiveIndices.get(i);
            shares[targetIndex] = shares[targetIndex].add(BigInteger.ONE);
        }
    }

    private static String normalizeCurrency(String currency) {
        if (currency == null || currency.isBlank()) {
            throw new IllegalArgumentException("currency must not be blank");
        }
        var normalized = currency.strip().toUpperCase(Locale.ROOT);
        if (!CURRENCY_PATTERN.matcher(normalized).matches()) {
            throw new IllegalArgumentException("currency must be a 3-letter ISO-4217 code: " + currency);
        }
        return normalized;
    }
}
