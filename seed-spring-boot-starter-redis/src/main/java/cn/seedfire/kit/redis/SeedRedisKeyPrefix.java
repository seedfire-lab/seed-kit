package cn.seedfire.kit.redis;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * 强制 Redis 命名空间 Key 前缀校验与拼装器（不可变、线程安全）。
 *
 * <p>落实星火生态「逻辑 DB 编号 + 命名空间前缀」双重隔离红线，同时通过以下段级规则兼顾防碰撞与 IPv6 兼容：
 * <ul>
 *   <li>前缀主体（去掉可选尾冒号）须匹配 {@code ^[a-z0-9][a-z0-9_-]{1,31}$}（自动归一化为带尾冒号，如 {@code seednotify:}）；</li>
 *   <li>{@link #key(String...)} 的所有段均严禁包含空白字符、控制字符及 Redis Glob 通配符（{@code *}、{@code ?}、{@code [}、{@code ]}）；</li>
 *   <li><b>非末尾路由段</b>（如 {@code lock}/{@code rl}/{@code nonce}/{@code idem} 与业务 {@code scope}）严禁包含 {@code :}，从数学上杜绝跨子命名空间碰撞；</li>
 *   <li><b>末尾自由段</b>（如 {@code bucket}、{@code lockName}、{@code nonce}、{@code idempotencyKey}）允许包含 {@code :}，
 *       天然兼容 IPv6 地址（如 {@code login:2001:db8::1}）与复合业务键（如 {@code pay:order:1001}）；</li>
 *   <li><b>不可信外部输入清洗提示</b>：末尾段虽允许 {@code :}，但仍严格拒绝空白、控制字符与 Glob 通配符（{@code * ? [ ]}）并抛出
 *       {@link IllegalArgumentException}；当 {@code bucket}/{@code lockName} 拼接不可信外部输入（如未清洗的
 *       {@code X-Forwarded-For} 或登录表单 {@code username}）时，调用方须先做白名单校验或短哈希清洗，避免非法输入演变为 500。</li>
 * </ul>
 */
public final class SeedRedisKeyPrefix {

    private static final Pattern PREFIX_BODY_PATTERN = Pattern.compile("^[a-z0-9][a-z0-9_-]{1,31}$");

    private final String rawPrefix;

    /**
     * 构造规范化命名空间前缀（允许传入 {@code "seednotify"} 或 {@code "seednotify:"}）。
     *
     * @param prefix 命名空间前缀（不可为空白，去掉可选单个尾冒号后须匹配 {@code ^[a-z0-9][a-z0-9_-]{1,31}$}）
     */
    public SeedRedisKeyPrefix(String prefix) {
        if (prefix == null || prefix.isBlank()) {
            throw new IllegalArgumentException("seed.redis.key-prefix must not be blank");
        }
        String trimmed = prefix.strip();
        if (trimmed.endsWith(":")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        if (!PREFIX_BODY_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException(
                    "seed.redis.key-prefix must match ^[a-z0-9][a-z0-9_-]{1,31}:?$ but got: " + prefix);
        }
        this.rawPrefix = trimmed + ":";
    }

    /** 静态工厂方法。 */
    public static SeedRedisKeyPrefix of(String prefix) {
        return new SeedRedisKeyPrefix(prefix);
    }

    /** 返回带尾冒号的规范命名空间前缀（如 {@code "seednotify:"}）。 */
    public String rawPrefix() {
        return this.rawPrefix;
    }

    /**
     * 在当前命名空间下拼装完整 Redis Key（格式 {@code <prefix><seg0>:<seg1>:...}）。
     *
     * @param segments 至少 1 个非空段；非末尾段严禁含 {@code :}，末尾段允许含 {@code :}
     */
    public String key(String... segments) {
        if (segments == null || segments.length == 0) {
            throw new IllegalArgumentException("segments must not be empty");
        }
        int totalLength = this.rawPrefix.length() + segments.length;
        for (int i = 0; i < segments.length; i++) {
            boolean allowColon = (i == segments.length - 1);
            validateSegment(segments[i], i, allowColon);
            totalLength += segments[i].length();
        }
        StringBuilder sb = new StringBuilder(totalLength);
        sb.append(this.rawPrefix);
        for (int i = 0; i < segments.length; i++) {
            if (i > 0) {
                sb.append(':');
            }
            sb.append(segments[i]);
        }
        return sb.toString();
    }

    /** 校验给定完整 Key 是否归属当前命名空间（{@code null} 或仅等于前缀本身返回 {@code false}）。 */
    public boolean belongsToNamespace(String fullKey) {
        return fullKey != null
                && fullKey.startsWith(this.rawPrefix)
                && fullKey.length() > this.rawPrefix.length();
    }

    /** 断言给定完整 Key 归属当前命名空间，否则抛出 {@link IllegalArgumentException}。 */
    public String requireNamespaced(String fullKey) {
        if (!belongsToNamespace(fullKey)) {
            throw new IllegalArgumentException(
                    "Redis key does not belong to namespace '" + this.rawPrefix + "': " + fullKey);
        }
        return fullKey;
    }

    private static void validateSegment(String segment, int index, boolean allowColon) {
        if (segment == null || segment.isEmpty()) {
            throw new IllegalArgumentException("Redis key segment[" + index + "] must not be empty");
        }
        for (int i = 0; i < segment.length(); i++) {
            char c = segment.charAt(i);
            if (Character.isISOControl(c) || Character.isSpaceChar(c) || Character.isWhitespace(c)
                    || c == '*' || c == '?' || c == '[' || c == ']') {
                throw new IllegalArgumentException(
                        "Redis key segment[" + index + "] contains illegal character: " + segment);
            }
            if (!allowColon && c == ':') {
                throw new IllegalArgumentException(
                        "Non-final Redis key segment[" + index + "] must not contain ':': " + segment);
            }
        }
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        return o instanceof SeedRedisKeyPrefix other && this.rawPrefix.equals(other.rawPrefix);
    }

    @Override
    public int hashCode() {
        return Objects.hashCode(this.rawPrefix);
    }

    @Override
    public String toString() {
        return this.rawPrefix;
    }
}
