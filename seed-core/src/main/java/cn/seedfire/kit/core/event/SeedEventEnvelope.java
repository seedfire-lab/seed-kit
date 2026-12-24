package cn.seedfire.kit.core.event;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

import cn.seedfire.kit.core.id.Ulid;
import cn.seedfire.kit.core.text.SlugCodes;

/**
 * 星火生态全局统一跨服务事件信封契约（纯 JDK 17 泛型不可变 {@code record}，零第三方编译依赖）。
 *
 * <p>适用于业务生产方本地 Outbox、独立事件中枢（{@code SeedEvent}）与业务消费方 Inbox 的端到端标准传输契约：
 * <ul>
 *   <li><b>构造器严格模式 vs {@link Builder} 默认值分层</b>：
 *       规范紧凑构造器面向入站反序列化与持久化还原，<b>绝不静默自动生成 {@code eventId}、{@code occurredAt} 或回退
 *       {@code orderingKey}</b>，且对所有标识与文本字段严禁首尾空白与 ISO 控制字符（不做静默 {@code strip()} 改写），杜绝生产方漏传或拼错
 *       {@code eventId} 时因静默生成新 ULID 导致全局幂等键失效，亦防止 {@code traceId}/{@code aggregateId} 携带换行符引发头注入或轨迹失配；
 *       业务生产方构造新事件请使用 {@link #builder()} / {@link #builder(String, String)}，由 {@link Builder#build()} 自动补齐默认
 *       {@code eventId}、{@code orderingKey}、{@code schemaVersion = 1} 与 {@code occurredAt}；</li>
 *   <li><b>泛型与入站隔离约定</b>：业务生产/消费方使用强类型领域 DTO（如 {@code SeedEventEnvelope<OrderPaidPayload>}）；
 *       中枢与传输层在 Web/Jackson 层使用 {@code SeedEventEnvelope<JsonNode>} 直接透传原生嵌套 JSON，零二次字符串转义。
 *       单条（{@code publish}）与批量（{@code publish-batch}）入站接口如需统一输出 {@code REJECTED(INVALID_ENVELOPE)}
 *       或逐条隔离错误，建议先解析为 {@code JsonNode} / {@code List<JsonNode>} 再显式绑定 {@code SeedEventEnvelope}；
 *       若入站需防可选字段拼写错误（如 {@code deliverAt} 误写），可在中枢侧 {@code JsonMapper} 开启 {@code FAIL_ON_UNKNOWN_PROPERTIES}；</li>
 *   <li><b>双版本字段语义</b>：{@code eventType} 末尾 {@code .vN} 标识不兼容的大版本事件路由契约，
 *       {@code schemaVersion}（{@code [1, 32767]}，对齐 PostgreSQL {@code SMALLINT}）标识同一事件类型下的载荷结构修订号，
 *       两者允许独立演进；</li>
 *   <li><b>安全与 JSON 序列化洁癖</b>：{@link #toString()} 仅输出标量摘要与 {@code headerKeys}，绝不打印
 *       {@code payload} 与 {@code headers} 明文值；所有辅助方法均不以 {@code get}/{@code is} 开头，确保 Jackson 严格输出固定 12 字段。</li>
 * </ul>
 *
 * @param <T>           事件业务载荷类型（不可为 {@code null}）
 * @param eventId       全局唯一事件 ID（必填合法 26 位 {@link Ulid}，内部归一化为大写，兼作全局幂等键；{@link Builder} 空白时自动签发）
 * @param eventType     四段式事件类型编码（必填，严禁首尾空白，如 {@code pay.order.paid.v1}，最长 {@value #MAX_EVENT_TYPE_LENGTH}）
 * @param source        生产方应用编码（必填，严禁首尾空白，符合 {@link SlugCodes}，最长 {@value #MAX_SOURCE_LENGTH}）
 * @param aggregateType 领域聚合根类型（必填非空白，如 {@code PAYMENT_ORDER}，最长 {@value #MAX_AGGREGATE_TYPE_LENGTH}）
 * @param aggregateId   业务主单号或聚合根 ID（必填非空白，最长 {@value #MAX_AGGREGATE_ID_LENGTH}）
 * @param orderingKey   顺序分区键（必填非空白，最长 {@value #MAX_ORDERING_KEY_LENGTH}；{@link Builder} 空白时默认回退为 {@code aggregateId}）
 * @param schemaVersion 载荷结构版本号（须在 {@code [1, 32767]}，{@link Builder} 默认 {@value #DEFAULT_SCHEMA_VERSION}）
 * @param occurredAt    业务事件真实发生时间（UTC {@link Instant}，必填非 {@code null}；{@link Builder} 为 {@code null} 时默认 {@link Instant#now()}）
 * @param deliverAt     可选跨系统延迟投递时间（{@code null} 表示立即投递）
 * @param traceId       全链路追踪 ID（必填非空白，最长 {@value #MAX_TRACE_ID_LENGTH}）
 * @param headers       扩展字符串元数据（{@code null} 归一为不可变空 Map，最多 {@value #MAX_HEADERS_ENTRIES} 项，key 须匹配 {@code ^[A-Za-z0-9_.-]{1,64}$}，value 非 {@code null} 且禁控制字符）
 * @param payload       业务载荷对象（不可为 {@code null}；涉钱金额约定使用 {@code amountFen} 整数分与 ISO-4217 {@code currency}）
 */
public record SeedEventEnvelope<T>(
        String eventId,
        String eventType,
        String source,
        String aggregateType,
        String aggregateId,
        String orderingKey,
        int schemaVersion,
        Instant occurredAt,
        Instant deliverAt,
        String traceId,
        Map<String, String> headers,
        T payload
) {

    /** 标准四段式事件类型正则：{@code <domain>.<aggregate>.<action>.v<N>}（如 {@code pay.order.paid.v1}）。 */
    public static final Pattern EVENT_TYPE_PATTERN =
            Pattern.compile("^[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*){2}\\.v[1-9][0-9]*$");

    /** 扩展头 key 安全字符集正则（禁止空白、冒号与控制字符，防日志注入与 HTTP 头注入）。 */
    public static final Pattern HEADER_KEY_PATTERN = Pattern.compile("^[A-Za-z0-9_.-]{1,64}$");

    /** 默认载荷结构版本号。 */
    public static final int DEFAULT_SCHEMA_VERSION = 1;

    /** 最大载荷结构版本号（对齐 PostgreSQL {@code SMALLINT} 上限）。 */
    public static final int MAX_SCHEMA_VERSION = Short.MAX_VALUE;

    /** {@code eventType} 最大长度。 */
    public static final int MAX_EVENT_TYPE_LENGTH = 128;

    /** {@code source} 最大长度。 */
    public static final int MAX_SOURCE_LENGTH = 64;

    /** {@code aggregateType} 最大长度。 */
    public static final int MAX_AGGREGATE_TYPE_LENGTH = 64;

    /** {@code aggregateId} 最大长度。 */
    public static final int MAX_AGGREGATE_ID_LENGTH = 128;

    /** {@code orderingKey} 最大长度。 */
    public static final int MAX_ORDERING_KEY_LENGTH = 128;

    /** {@code traceId} 最大长度。 */
    public static final int MAX_TRACE_ID_LENGTH = 64;

    /** {@code headers} 最大键值对条目数。 */
    public static final int MAX_HEADERS_ENTRIES = 64;

    /** 单个 header key 最大长度。 */
    public static final int MAX_HEADER_KEY_LENGTH = 64;

    /** 单个 header value 最大长度。 */
    public static final int MAX_HEADER_VALUE_LENGTH = 512;

    /** 标准扩展头：重放标记（{@code "true"} / {@code "false"}，仅用于观测审计，严禁据此跳过消费端幂等检查）。 */
    public static final String HEADER_REPLAY = "replay";

    /** 标准扩展头：批量重放批次号。 */
    public static final String HEADER_REPLAY_BATCH_ID = "replayBatchId";

    /** 标准扩展头：租户标识。 */
    public static final String HEADER_TENANT_ID = "tenantId";

    public SeedEventEnvelope {
        if (eventId == null || !Ulid.isValid(eventId)) {
            throw new IllegalArgumentException(
                    "eventId must be a valid 26-char ULID (length=" + (eventId == null ? 0 : eventId.length()) + ")");
        }
        eventId = eventId.toUpperCase(Locale.ROOT);

        if (eventType == null || eventType.length() > MAX_EVENT_TYPE_LENGTH
                || !EVENT_TYPE_PATTERN.matcher(eventType).matches()) {
            throw new IllegalArgumentException(
                    "eventType must match ^[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*){2}\\.v[1-9][0-9]*$ (<= "
                            + MAX_EVENT_TYPE_LENGTH + ", length="
                            + (eventType == null ? 0 : eventType.length()) + ")");
        }

        if (source == null || source.length() > MAX_SOURCE_LENGTH || !SlugCodes.isValid(source)) {
            throw new IllegalArgumentException(
                    "source must match ^[a-z0-9][a-z0-9_-]{1,63}$ (<= " + MAX_SOURCE_LENGTH
                            + ", length=" + (source == null ? 0 : source.length()) + ")");
        }

        aggregateType = requireStrictBoundedText(aggregateType, "aggregateType", MAX_AGGREGATE_TYPE_LENGTH);
        aggregateId = requireStrictBoundedText(aggregateId, "aggregateId", MAX_AGGREGATE_ID_LENGTH);
        orderingKey = requireStrictBoundedText(orderingKey, "orderingKey", MAX_ORDERING_KEY_LENGTH);

        if (schemaVersion < 1 || schemaVersion > MAX_SCHEMA_VERSION) {
            throw new IllegalArgumentException(
                    "schemaVersion must be between 1 and " + MAX_SCHEMA_VERSION + ": " + schemaVersion);
        }

        if (occurredAt == null) {
            throw new IllegalArgumentException("occurredAt must not be null");
        }

        traceId = requireStrictBoundedText(traceId, "traceId", MAX_TRACE_ID_LENGTH);
        headers = freezeHeaders(headers);

        if (payload == null) {
            throw new IllegalArgumentException("payload must not be null");
        }
    }

    /** 创建新的事件信封链式构建器（默认自动补齐 {@code eventId}、{@code orderingKey}、{@code schemaVersion = 1}、{@code occurredAt}）。 */
    public static <T> Builder<T> builder() {
        return new Builder<>();
    }

    /** 创建预填 {@code eventType} 与 {@code source} 的链式构建器。 */
    public static <T> Builder<T> builder(String eventType, String source) {
        return new Builder<T>().eventType(eventType).source(source);
    }

    /**
     * 返回替换整个 {@code headers} 后的新信封浅拷贝（不修改原信封；传入 {@code null} 或空 Map 表示清空全部扩展头）。
     */
    public SeedEventEnvelope<T> withHeaders(Map<String, String> newHeaders) {
        return new SeedEventEnvelope<>(
                this.eventId,
                this.eventType,
                this.source,
                this.aggregateType,
                this.aggregateId,
                this.orderingKey,
                this.schemaVersion,
                this.occurredAt,
                this.deliverAt,
                this.traceId,
                newHeaders,
                this.payload
        );
    }

    /**
     * 返回在原有 {@code headers} 基础上叠加 {@code extraHeaders} 后的新信封浅拷贝（不修改原信封；同名键以新值覆盖）。
     *
     * <p>传入 {@code null} 或空 Map 表示不追加任何扩展头，直接返回 {@code this}。
     * 典型用于事件中枢出站投递时动态注入 {@value #HEADER_REPLAY} / {@value #HEADER_REPLAY_BATCH_ID}。
     */
    public SeedEventEnvelope<T> withAddedHeaders(Map<String, String> extraHeaders) {
        if (extraHeaders == null || extraHeaders.isEmpty()) {
            return this;
        }
        Map<String, String> cleanExtra = freezeHeaders(extraHeaders);
        Map<String, String> merged = new LinkedHashMap<>(this.headers.size() + cleanExtra.size());
        merged.putAll(this.headers);
        merged.putAll(cleanExtra);
        return withHeaders(merged);
    }

    /** 返回追加或覆盖单个 header 后的新信封浅拷贝（不修改原信封）。 */
    public SeedEventEnvelope<T> withHeader(String key, String value) {
        String validKey = validateHeaderKey(key);
        String validValue = validateHeaderValue(validKey, value);
        Map<String, String> merged = new LinkedHashMap<>(this.headers.size() + 1);
        merged.putAll(this.headers);
        merged.put(validKey, validValue);
        return withHeaders(merged);
    }

    /** 判断当前事件是否声明了延迟投递时间（{@code deliverAt != null}）。 */
    public boolean delayed() {
        return this.deliverAt != null;
    }

    /**
     * 判断当前事件是否带有重放标记（{@code headers.get("replay")} 为 {@code "true"}，大小写不敏感）。
     *
     * <p><b>安全红线</b>：本标记<b>仅用于日志观测、审计追踪与告警抑制，严禁消费方据此跳过 {@code <app>_inbox_event} 幂等去重检查</b>。
     */
    public boolean replayed() {
        return "true".equalsIgnoreCase(this.headers.get(HEADER_REPLAY));
    }

    /** 按键读取扩展头（不存在或入参为 {@code null} 返回 {@code null}）。 */
    public String header(String key) {
        return key == null ? null : this.headers.get(key);
    }

    /**
     * 安全脱敏摘要输出：仅包含事件标量元数据与 {@code headerKeys}，隐去 {@code payload} 与 {@code headers} 值以防日志泄漏敏感业务数据。
     */
    @Override
    public String toString() {
        return "SeedEventEnvelope[eventId=" + this.eventId
                + ", eventType=" + this.eventType
                + ", source=" + this.source
                + ", aggregateType=" + this.aggregateType
                + ", aggregateId=" + this.aggregateId
                + ", orderingKey=" + this.orderingKey
                + ", schemaVersion=" + this.schemaVersion
                + ", occurredAt=" + this.occurredAt
                + ", deliverAt=" + this.deliverAt
                + ", traceId=" + this.traceId
                + ", headerKeys=" + this.headers.keySet()
                + ", payload=[REDACTED]]";
    }

    private static String requireStrictBoundedText(String value, String fieldName, int maxLength) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        if (value.length() > maxLength) {
            throw new IllegalArgumentException(
                    fieldName + " exceeds max length " + maxLength + ": " + value.length());
        }
        if (Character.isWhitespace(value.charAt(0)) || Character.isWhitespace(value.charAt(value.length() - 1))) {
            throw new IllegalArgumentException(fieldName + " must not have leading or trailing whitespace");
        }
        for (int i = 0; i < value.length(); i++) {
            if (Character.isISOControl(value.charAt(i))) {
                throw new IllegalArgumentException(fieldName + " must not contain ISO control characters");
            }
        }
        return value;
    }

    private static Map<String, String> freezeHeaders(Map<String, String> rawHeaders) {
        if (rawHeaders == null || rawHeaders.isEmpty()) {
            return Map.of();
        }
        if (rawHeaders.size() > MAX_HEADERS_ENTRIES) {
            throw new IllegalArgumentException(
                    "headers must not exceed " + MAX_HEADERS_ENTRIES + " entries: " + rawHeaders.size());
        }
        Map<String, String> copy = new LinkedHashMap<>(rawHeaders.size());
        for (Map.Entry<String, String> entry : rawHeaders.entrySet()) {
            String validKey = validateHeaderKey(entry.getKey());
            String validValue = validateHeaderValue(validKey, entry.getValue());
            copy.put(validKey, validValue);
        }
        return Collections.unmodifiableMap(copy);
    }

    private static String validateHeaderKey(String key) {
        if (key == null || key.length() > MAX_HEADER_KEY_LENGTH || !HEADER_KEY_PATTERN.matcher(key).matches()) {
            throw new IllegalArgumentException("header key must match ^[A-Za-z0-9_.-]{1,64}$");
        }
        return key;
    }

    private static String validateHeaderValue(String key, String value) {
        if (value == null) {
            throw new IllegalArgumentException("header value for key '" + key + "' must not be null");
        }
        if (value.length() > MAX_HEADER_VALUE_LENGTH) {
            throw new IllegalArgumentException(
                    "header value for key '" + key + "' exceeds max length "
                            + MAX_HEADER_VALUE_LENGTH + ": " + value.length());
        }
        for (int i = 0; i < value.length(); i++) {
            if (Character.isISOControl(value.charAt(i))) {
                throw new IllegalArgumentException(
                        "header value for key '" + key + "' must not contain ISO control characters");
            }
        }
        return value;
    }

    /**
     * {@link SeedEventEnvelope} 链式构建器（面向生产方构造新事件，自动填充 {@code eventId}、{@code orderingKey}、
     * {@code schemaVersion = 1} 与 {@code occurredAt} 默认值）。
     */
    public static final class Builder<T> {

        private String eventId;
        private String eventType;
        private String source;
        private String aggregateType;
        private String aggregateId;
        private String orderingKey;
        private int schemaVersion = DEFAULT_SCHEMA_VERSION;
        private Instant occurredAt;
        private Instant deliverAt;
        private String traceId;
        private final Map<String, String> headers = new LinkedHashMap<>();
        private T payload;

        private Builder() {
        }

        public Builder<T> eventId(String eventId) {
            this.eventId = eventId;
            return this;
        }

        public Builder<T> eventType(String eventType) {
            this.eventType = eventType;
            return this;
        }

        public Builder<T> source(String source) {
            this.source = source;
            return this;
        }

        public Builder<T> aggregateType(String aggregateType) {
            this.aggregateType = aggregateType;
            return this;
        }

        public Builder<T> aggregateId(String aggregateId) {
            this.aggregateId = aggregateId;
            return this;
        }

        public Builder<T> orderingKey(String orderingKey) {
            this.orderingKey = orderingKey;
            return this;
        }

        public Builder<T> schemaVersion(int schemaVersion) {
            this.schemaVersion = schemaVersion;
            return this;
        }

        public Builder<T> occurredAt(Instant occurredAt) {
            this.occurredAt = occurredAt;
            return this;
        }

        public Builder<T> deliverAt(Instant deliverAt) {
            this.deliverAt = deliverAt;
            return this;
        }

        public Builder<T> traceId(String traceId) {
            this.traceId = traceId;
            return this;
        }

        public Builder<T> putHeader(String key, String value) {
            this.headers.put(key, value);
            return this;
        }

        public Builder<T> headers(Map<String, String> entries) {
            this.headers.clear();
            if (entries != null) {
                this.headers.putAll(entries);
            }
            return this;
        }

        public Builder<T> payload(T payload) {
            this.payload = payload;
            return this;
        }

        public SeedEventEnvelope<T> build() {
            String resolvedEventId = (this.eventId == null || this.eventId.isBlank())
                    ? Ulid.next()
                    : this.eventId;
            String resolvedOrderingKey = (this.orderingKey == null || this.orderingKey.isBlank())
                    ? this.aggregateId
                    : this.orderingKey;
            Instant resolvedOccurredAt = (this.occurredAt == null)
                    ? Instant.now()
                    : this.occurredAt;
            return new SeedEventEnvelope<>(
                    resolvedEventId,
                    this.eventType,
                    this.source,
                    this.aggregateType,
                    this.aggregateId,
                    resolvedOrderingKey,
                    this.schemaVersion,
                    resolvedOccurredAt,
                    this.deliverAt,
                    this.traceId,
                    this.headers,
                    this.payload
            );
        }
    }
}
