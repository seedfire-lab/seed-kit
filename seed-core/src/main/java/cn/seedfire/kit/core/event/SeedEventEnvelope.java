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
 *   <li><b>泛型分层使用</b>：业务生产/消费方使用强类型领域 DTO（如 {@code SeedEventEnvelope<OrderPaidPayload>}）；
 *       中枢与传输层在 Web/Jackson 层使用 {@code SeedEventEnvelope<JsonNode>} 直接透传原生嵌套 JSON，零二次字符串转义；</li>
 *   <li><b>强契约校验</b>：{@code eventId} 空白时自动签发 26 位 {@link Ulid}，非空时校验合法并归一化为大写；
 *       {@code eventType} 须匹配四段式点分小写版本正则；{@code source} 须符合 {@link SlugCodes} 契约；
 *       {@code orderingKey} 空白时自动回退为 {@code aggregateId}；{@code headers} 始终冻结为不可变映射；</li>
 *   <li><b>JSON 序列化洁癖</b>：所有辅助方法均不以 {@code get}/{@code is} 开头，确保 Jackson 严格输出固定 12 字段。</li>
 * </ul>
 *
 * @param <T>           事件业务载荷类型（不可为 {@code null}）
 * @param eventId       全局唯一事件 ID（26 位 {@link Ulid}，兼作全局幂等键；为空或空白时自动签发）
 * @param eventType     四段式事件类型编码（如 {@code pay.order.paid.v1}，最长 {@value #MAX_EVENT_TYPE_LENGTH}）
 * @param source        生产方应用编码（符合 {@link SlugCodes}，最长 {@value #MAX_SOURCE_LENGTH}）
 * @param aggregateType 领域聚合根类型（如 {@code PAYMENT_ORDER}，最长 {@value #MAX_AGGREGATE_TYPE_LENGTH}）
 * @param aggregateId   业务主单号或聚合根 ID（最长 {@value #MAX_AGGREGATE_ID_LENGTH}）
 * @param orderingKey   顺序分区键（为空或空白时默认回退为 {@code aggregateId}，最长 {@value #MAX_ORDERING_KEY_LENGTH}）
 * @param schemaVersion 载荷结构版本号（须 {@code >= 1}，Builder 默认 {@value #DEFAULT_SCHEMA_VERSION}）
 * @param occurredAt    业务事件真实发生时间（UTC {@link Instant}，为 {@code null} 时默认 {@link Instant#now()}）
 * @param deliverAt     可选跨系统延迟投递时间（{@code null} 表示立即投递）
 * @param traceId       全链路追踪 ID（必填非空白，最长 {@value #MAX_TRACE_ID_LENGTH}）
 * @param headers       扩展字符串元数据（不可变映射，最多 {@value #MAX_HEADERS_ENTRIES} 项，键与值均不可为 {@code null}）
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

    /** 默认载荷结构版本号。 */
    public static final int DEFAULT_SCHEMA_VERSION = 1;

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
        if (eventId == null || eventId.isBlank()) {
            eventId = Ulid.next();
        } else {
            String trimmedId = eventId.strip();
            if (!Ulid.isValid(trimmedId)) {
                throw new IllegalArgumentException("eventId must be a valid 26-char ULID: " + eventId);
            }
            eventId = trimmedId.toUpperCase(Locale.ROOT);
        }

        eventType = requireBoundedText(eventType, "eventType", MAX_EVENT_TYPE_LENGTH);
        if (!EVENT_TYPE_PATTERN.matcher(eventType).matches()) {
            throw new IllegalArgumentException(
                    "eventType must match ^[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*){2}\\.v[1-9][0-9]*$: " + eventType);
        }

        source = requireBoundedText(source, "source", MAX_SOURCE_LENGTH);
        SlugCodes.requireValid(source, "source");

        aggregateType = requireBoundedText(aggregateType, "aggregateType", MAX_AGGREGATE_TYPE_LENGTH);
        aggregateId = requireBoundedText(aggregateId, "aggregateId", MAX_AGGREGATE_ID_LENGTH);

        if (orderingKey == null || orderingKey.isBlank()) {
            orderingKey = aggregateId;
        } else {
            orderingKey = requireBoundedText(orderingKey, "orderingKey", MAX_ORDERING_KEY_LENGTH);
        }

        if (schemaVersion < 1) {
            throw new IllegalArgumentException("schemaVersion must be >= 1: " + schemaVersion);
        }

        occurredAt = (occurredAt == null) ? Instant.now() : occurredAt;
        traceId = requireBoundedText(traceId, "traceId", MAX_TRACE_ID_LENGTH);
        headers = freezeHeaders(headers);

        if (payload == null) {
            throw new IllegalArgumentException("payload must not be null");
        }
    }

    /** 创建新的事件信封链式构建器（{@code schemaVersion} 默认为 {@value #DEFAULT_SCHEMA_VERSION}）。 */
    public static <T> Builder<T> builder() {
        return new Builder<>();
    }

    /** 创建预填 {@code eventType} 与 {@code source} 的链式构建器。 */
    public static <T> Builder<T> builder(String eventType, String source) {
        return new Builder<T>().eventType(eventType).source(source);
    }

    /** 返回替换整个 {@code headers} 后的新信封浅拷贝（不修改原信封）。 */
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
     * <p>典型用于事件中枢出站投递时动态注入 {@value #HEADER_REPLAY} / {@value #HEADER_REPLAY_BATCH_ID}。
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
        String cleanKey = validateHeaderKey(key);
        String validValue = validateHeaderValue(cleanKey, value);
        Map<String, String> merged = new LinkedHashMap<>(this.headers.size() + 1);
        merged.putAll(this.headers);
        merged.put(cleanKey, validValue);
        return withHeaders(merged);
    }

    /** 判断当前事件是否声明了延迟投递时间（{@code deliverAt != null}）。 */
    public boolean delayed() {
        return this.deliverAt != null;
    }

    /** 判断当前事件是否带有重放标记（{@code headers.get("replay")} 为 {@code "true"}，大小写不敏感）。 */
    public boolean replayed() {
        return "true".equalsIgnoreCase(this.headers.get(HEADER_REPLAY));
    }

    /** 按键读取扩展头（不存在或入参为 {@code null} 返回 {@code null}）。 */
    public String header(String key) {
        return key == null ? null : this.headers.get(key);
    }

    private static String requireBoundedText(String value, String fieldName, int maxLength) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        String stripped = value.strip();
        if (stripped.length() > maxLength) {
            throw new IllegalArgumentException(
                    fieldName + " exceeds max length " + maxLength + ": " + stripped.length());
        }
        return stripped;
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
            String cleanKey = validateHeaderKey(entry.getKey());
            if (copy.containsKey(cleanKey)) {
                throw new IllegalArgumentException("Duplicate header key after trimming: " + cleanKey);
            }
            String value = validateHeaderValue(cleanKey, entry.getValue());
            copy.put(cleanKey, value);
        }
        return Collections.unmodifiableMap(copy);
    }

    private static String validateHeaderKey(String rawKey) {
        if (rawKey == null || rawKey.isBlank()) {
            throw new IllegalArgumentException("header key must not be blank");
        }
        String cleanKey = rawKey.strip();
        if (cleanKey.length() > MAX_HEADER_KEY_LENGTH) {
            throw new IllegalArgumentException(
                    "header key exceeds max length " + MAX_HEADER_KEY_LENGTH + ": " + cleanKey.length());
        }
        return cleanKey;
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
        return value;
    }

    /** {@link SeedEventEnvelope} 链式构建器。 */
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
                    this.headers,
                    this.payload
            );
        }
    }
}
