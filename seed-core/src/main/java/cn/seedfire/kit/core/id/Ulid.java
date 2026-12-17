package cn.seedfire.kit.core.id;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;
import java.util.Random;
import java.util.concurrent.ThreadLocalRandom;

/**
 * ULID（Universally Unique Lexicographically Sortable Identifier）生成器与校验工具。
 *
 * <p>结构为 48-bit 毫秒时间戳 + 80-bit 随机数，采用 Crockford Base32 编码为 26 个大写字符：
 * <ul>
 *   <li>字典序近似时间序，适合作为链路追踪 ID、日志排序键与分布式主键；</li>
 *   <li>同一毫秒内多次生成不保证严格单调递增（随机位独立生成）；</li>
 *   <li>默认采用固定 16 分片的 {@link SecureRandom} 池，兼顾高并发低锁竞争与虚拟线程（Virtual Threads）友好性；</li>
 *   <li>纯 JDK 零依赖，支持注入 {@link Clock} 与 {@link Random} 以便单元测试。</li>
 * </ul>
 */
public final class Ulid {

    /** ULID 标准字符串长度。 */
    public static final int LENGTH = 26;

    /** 最大支持时间戳（48-bit 无符号整数上限：{@code 2^48 - 1}）。 */
    public static final long MAX_TIMESTAMP = (1L << 48) - 1L;

    private static final int RANDOM_POOL_SIZE = 16;

    private static final char[] ENCODING = "0123456789ABCDEFGHJKMNPQRSTVWXYZ".toCharArray();

    private static final byte[] DECODING = new byte[128];

    private static final SecureRandom[] RANDOM_POOL = new SecureRandom[RANDOM_POOL_SIZE];

    static {
        Arrays.fill(DECODING, (byte) -1);
        for (int i = 0; i < ENCODING.length; i++) {
            char c = ENCODING[i];
            DECODING[c] = (byte) i;
            if (c >= 'A' && c <= 'Z') {
                DECODING[Character.toLowerCase(c)] = (byte) i;
            }
        }
        for (int i = 0; i < RANDOM_POOL_SIZE; i++) {
            RANDOM_POOL[i] = new SecureRandom();
        }
    }

    private Ulid() {
    }

    /** 使用系统时钟与默认分片 {@link SecureRandom} 生成一个新的 26 位 ULID 字符串。 */
    public static String next() {
        return next(System.currentTimeMillis(), defaultRandom());
    }

    /** 使用指定毫秒时间戳与默认分片 {@link SecureRandom} 生成 ULID。 */
    public static String fromTimestamp(long epochMillis) {
        return next(epochMillis, defaultRandom());
    }

    /** 使用指定时钟与随机源生成 ULID（便于测试或定制随机源）。 */
    public static String next(Clock clock, Random random) {
        Objects.requireNonNull(clock, "clock must not be null");
        Objects.requireNonNull(random, "random must not be null");
        return next(clock.millis(), random);
    }

    /** 使用指定毫秒时间戳与随机源生成 ULID。 */
    public static String next(long epochMillis, Random random) {
        Objects.requireNonNull(random, "random must not be null");
        byte[] randomness = new byte[10];
        random.nextBytes(randomness);
        return encode(epochMillis, randomness);
    }

    /**
     * 校验字符串是否为合法的 Crockford Base32 ULID（大小写不敏感，且首字符不超过 {@code '7'} 以防 48-bit 溢出）。
     */
    public static boolean isValid(String candidate) {
        if (candidate == null || candidate.length() != LENGTH) {
            return false;
        }
        char first = candidate.charAt(0);
        if (first < '0' || first > '7') {
            return false;
        }
        for (int i = 0; i < LENGTH; i++) {
            char c = candidate.charAt(i);
            if (c >= DECODING.length || DECODING[c] < 0) {
                return false;
            }
        }
        return true;
    }

    /**
     * 从合法 ULID 字符串中提取 48-bit 毫秒时间戳。
     *
     * @throws IllegalArgumentException 输入非法时抛出
     */
    public static long extractTimestamp(String ulid) {
        if (!isValid(ulid)) {
            throw new IllegalArgumentException("Invalid ULID: " + ulid);
        }
        long time = 0L;
        for (int i = 0; i < 10; i++) {
            time = (time << 5) | DECODING[ulid.charAt(i)];
        }
        return time;
    }

    /**
     * 从合法 ULID 字符串中提取 {@link Instant} 时间戳。
     *
     * @throws IllegalArgumentException 输入非法时抛出
     */
    public static Instant extractInstant(String ulid) {
        return Instant.ofEpochMilli(extractTimestamp(ulid));
    }

    /** 底层编码入口（包内可见，便于确定性单测）。 */
    static String encode(long time, byte[] randomness) {
        if (time < 0 || time > MAX_TIMESTAMP) {
            throw new IllegalArgumentException("Timestamp out of 48-bit unsigned range: " + time);
        }
        if (randomness == null || randomness.length != 10) {
            throw new IllegalArgumentException("Randomness must be exactly 10 bytes");
        }
        char[] out = new char[LENGTH];
        long t = time;
        for (int i = 9; i >= 0; i--) {
            out[i] = ENCODING[(int) (t & 31L)];
            t >>>= 5;
        }
        long hi = 0L;
        for (int i = 0; i < 5; i++) {
            hi = (hi << 8) | (randomness[i] & 0xFFL);
        }
        long lo = 0L;
        for (int i = 5; i < 10; i++) {
            lo = (lo << 8) | (randomness[i] & 0xFFL);
        }
        for (int i = 0; i < 8; i++) {
            out[25 - i] = ENCODING[(int) (lo & 31L)];
            lo >>>= 5;
        }
        for (int i = 0; i < 8; i++) {
            out[17 - i] = ENCODING[(int) (hi & 31L)];
            hi >>>= 5;
        }
        return new String(out);
    }

    private static SecureRandom defaultRandom() {
        return RANDOM_POOL[ThreadLocalRandom.current().nextInt(RANDOM_POOL_SIZE)];
    }
}
