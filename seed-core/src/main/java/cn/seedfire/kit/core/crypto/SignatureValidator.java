package cn.seedfire.kit.core.crypto;

import java.math.BigInteger;
import java.time.Clock;
import java.time.Duration;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.regex.Pattern;

/**
 * 与 {@link CanonicalRequestSigner} 和 {@link SeedSignatureHeaders} 配套的纯 JDK 协议头校验器。
 *
 * <p>统一校验 Unix Epoch 秒时间戳格式、时间窗口漂移（默认 {@code ±300s}）与 Nonce 字符集/长度，
 * 供 Servlet、WebFlux 与原生 Java 进程共享一致的安全校验基线。
 */
public final class SignatureValidator {

    /** 默认允许的最大时钟偏移（±300 秒）。 */
    public static final Duration DEFAULT_MAX_CLOCK_SKEW = Duration.ofSeconds(300);

    /** 标准 Nonce 格式正则（16~64 位字母、数字、下划线或连字符，兼容 26 位 ULID）。 */
    public static final Pattern NONCE_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{16,64}$");

    private static final Pattern EPOCH_SECONDS_PATTERN = Pattern.compile("^[0-9]+$");    // 无符号十进制秒级时间戳正则

    private SignatureValidator() {
    }

    /** 校验 Nonce 非空且匹配 {@link #NONCE_PATTERN}。 */
    public static boolean isValidNonce(String nonce) {
        return nonce != null && NONCE_PATTERN.matcher(nonce).matches();
    }

    /**
     * 严格解析无符号十进制 Unix Epoch 秒字符串（拒绝前后空白、符号位、非数字及溢出，非法输入返回 {@link OptionalLong#empty()}）。
     */
    public static OptionalLong parseEpochSeconds(String rawTimestamp) {
        if (rawTimestamp == null || !EPOCH_SECONDS_PATTERN.matcher(rawTimestamp).matches()) {
            return OptionalLong.empty();
        }
        try {
            return OptionalLong.of(Long.parseLong(rawTimestamp));
        } catch (NumberFormatException ex) {
            return OptionalLong.empty();
        }
    }

    /**
     * 校验给定 Epoch 秒时间戳是否在允许时钟偏移窗口内（{@code |now - timestamp| <= maxClockSkew}）。
     *
     * <p>鉴于协议头 {@code X-Seed-Timestamp} 为整秒语义，{@code maxClockSkew} 须为非负整秒（{@code getNano() == 0}），
     * 避免亚秒级配置被静默截断；内部采用 {@link BigInteger} 计算差值杜绝溢出，同时自然拒绝误传的毫秒级时间戳。
     */
    public static boolean isTimestampWithinSkew(long timestampSeconds, Clock clock, Duration maxClockSkew) {
        Objects.requireNonNull(clock, "clock must not be null");
        Objects.requireNonNull(maxClockSkew, "maxClockSkew must not be null");
        if (maxClockSkew.isNegative()) {
            throw new IllegalArgumentException("maxClockSkew must not be negative: " + maxClockSkew);
        }
        if (maxClockSkew.getNano() != 0) {
            throw new IllegalArgumentException("maxClockSkew must be a whole number of seconds: " + maxClockSkew);
        }
        long nowSeconds = clock.instant().getEpochSecond();
        BigInteger diff = BigInteger.valueOf(timestampSeconds)
                .subtract(BigInteger.valueOf(nowSeconds))
                .abs();
        return diff.compareTo(BigInteger.valueOf(maxClockSkew.toSeconds())) <= 0;
    }

    /** 组合校验原始时间戳字符串格式及是否在 {@code maxClockSkew} 窗口内。 */
    public static boolean isValidTimestamp(String rawTimestamp, Clock clock, Duration maxClockSkew) {
        OptionalLong parsed = parseEpochSeconds(rawTimestamp);
        return parsed.isPresent() && isTimestampWithinSkew(parsed.getAsLong(), clock, maxClockSkew);
    }
}
