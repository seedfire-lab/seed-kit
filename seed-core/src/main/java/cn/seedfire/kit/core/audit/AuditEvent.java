package cn.seedfire.kit.core.audit;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import cn.seedfire.kit.core.id.Ulid;

/**
 * 星火生态旁路审计事件不可变模型（纯 JDK 17 零依赖）。
 *
 * <p>仅用于高频旁路型管理操作、接口访问或运维工具审计（配合 {@link AuditLogSink} 异步批量下沉）；
 * <b>强一致涉钱流水（支付、退款、财务核销）严禁走内存异步队列，必须随业务事务同步落库</b>。
 *
 * <p><b>不可变与标量红线</b>：
 * <ul>
 *   <li>{@code payload} 最多包含 {@value #MAX_PAYLOAD_ENTRIES} 项，且值仅允许 {@code null} 或严格不可变标量
 *       （{@link String}、不可变数值 {@link Byte}/{@link Short}/{@link Integer}/{@link Long}/{@link Float}/{@link Double}/{@link BigInteger}/{@link BigDecimal}、
 *       {@link Boolean}、{@link Instant}、{@link UUID}、{@link Enum}），构造期直接拒绝 {@code Map}/{@code Collection}/数组、
 *       可变 {@code Atomic*} 数值及普通 POJO，杜绝异步队列消费期间的并发篡改与深层嵌套膨胀；</li>
 *   <li>所有辅助方法均不以 {@code get}/{@code is} 开头，防止 JSON 序列化产生多余字段。</li>
 * </ul>
 *
 * @param eventId    全局唯一事件 ID（为空或空白时自动签发 26 位 {@link Ulid}）
 * @param traceId    全链路追踪 ID（可为 {@code null}，由异步调度器从发布线程 MDC 自动补齐）
 * @param service    服务标识（可为 {@code null}，由异步调度器按配置自动补齐）
 * @param actor      操作主体标识（如用户 ID、用户名或应用 Key，可为 {@code null}）
 * @param action     操作动作编码（必填非空白，如 {@code "ROUTE_UPDATE"}、{@code "USER_LOGIN"}）
 * @param resource   目标资源标识（如路由码、模板 ID，可为 {@code null}）
 * @param status     执行结果状态（如 {@code "SUCCESS"} / {@code "FAILED"}，可为 {@code null}）
 * @param costMs     操作耗时（毫秒，可为 {@code null}；非空时须 {@code >= 0}）
 * @param occurredAt 事件发生时间（UTC {@link Instant}，为 {@code null} 时默认 {@link Instant#now()}）
 * @param payload    扁平不可变标量扩展属性（永不为 {@code null}，最多 {@value #MAX_PAYLOAD_ENTRIES} 项）
 */
public record AuditEvent(
        String eventId,
        String traceId,
        String service,
        String actor,
        String action,
        String resource,
        String status,
        Long costMs,
        Instant occurredAt,
        Map<String, Object> payload
) {

    /** {@code payload} 允许的最大键值对条目数。 */
    public static final int MAX_PAYLOAD_ENTRIES = 64;

    /** {@code payload} 单个字符串值的最大字符数（防超大字符串撑爆有界内存队列）。 */
    public static final int MAX_PAYLOAD_STRING_CHARS = 4096;

    public AuditEvent {
        eventId = (eventId == null || eventId.isBlank()) ? Ulid.next() : eventId.strip();
        traceId = stripToNull(traceId);
        service = stripToNull(service);
        actor = stripToNull(actor);
        if (action == null || action.isBlank()) {
            throw new IllegalArgumentException("action must not be blank");
        }
        action = action.strip();
        resource = stripToNull(resource);
        status = stripToNull(status);
        if (costMs != null && costMs < 0L) {
            throw new IllegalArgumentException("costMs must not be negative: " + costMs);
        }
        occurredAt = (occurredAt == null) ? Instant.now() : occurredAt;
        payload = sanitizeAndFreezePayload(payload);
    }

    /** 创建以必填 {@code action} 为起点的流式构建器。 */
    public static Builder builder(String action) {
        return new Builder(action);
    }

    /** 返回补齐或替换 {@code traceId} 与 {@code service} 后的新事件副本。 */
    public AuditEvent withTraceIdAndService(String newTraceId, String newService) {
        return new AuditEvent(
                this.eventId,
                newTraceId,
                newService,
                this.actor,
                this.action,
                this.resource,
                this.status,
                this.costMs,
                this.occurredAt,
                this.payload
        );
    }

    /** 返回替换 {@code payload}（如后台线程脱敏后）的新事件副本。 */
    public AuditEvent withPayload(Map<String, Object> newPayload) {
        return new AuditEvent(
                this.eventId,
                this.traceId,
                this.service,
                this.actor,
                this.action,
                this.resource,
                this.status,
                this.costMs,
                this.occurredAt,
                newPayload
        );
    }

    private static Map<String, Object> sanitizeAndFreezePayload(Map<String, Object> rawPayload) {
        if (rawPayload == null || rawPayload.isEmpty()) {
            return Collections.emptyMap();
        }
        if (rawPayload.size() > MAX_PAYLOAD_ENTRIES) {
            throw new IllegalArgumentException(
                    "payload must not exceed " + MAX_PAYLOAD_ENTRIES + " entries: " + rawPayload.size());
        }
        Map<String, Object> copy = new LinkedHashMap<>(rawPayload.size());
        for (Map.Entry<String, Object> entry : rawPayload.entrySet()) {
            String rawKey = entry.getKey();
            if (rawKey == null || rawKey.isBlank()) {
                throw new IllegalArgumentException("payload key must not be blank");
            }
            String cleanKey = rawKey.strip();
            if (copy.containsKey(cleanKey)) {
                throw new IllegalArgumentException("Duplicate payload key after trimming: " + cleanKey);
            }
            Object value = entry.getValue();
            if (value != null) {
                validateImmutableScalar(cleanKey, value);
            }
            copy.put(cleanKey, value);
        }
        return Collections.unmodifiableMap(copy);
    }

    private static void validateImmutableScalar(String key, Object value) {
        if (value instanceof String str) {
            if (str.length() > MAX_PAYLOAD_STRING_CHARS) {
                throw new IllegalArgumentException(
                        "payload string value for key '" + key + "' exceeds max length "
                                + MAX_PAYLOAD_STRING_CHARS + ": " + str.length());
            }
            return;
        }
        if (value instanceof Double d) {
            if (!Double.isFinite(d)) {
                throw new IllegalArgumentException("payload double value for key '" + key + "' must be finite: " + d);
            }
            return;
        }
        if (value instanceof Float f) {
            if (!Float.isFinite(f)) {
                throw new IllegalArgumentException("payload float value for key '" + key + "' must be finite: " + f);
            }
            return;
        }
        if (value instanceof Boolean
                || value instanceof Integer
                || value instanceof Long
                || value instanceof Short
                || value instanceof Byte
                || value instanceof BigInteger
                || value instanceof BigDecimal
                || value instanceof Instant
                || value instanceof UUID
                || value instanceof Enum<?>) {
            return;
        }
        throw new IllegalArgumentException(
                "payload value for key '" + key + "' must be an immutable scalar type, got: "
                        + value.getClass().getName());
    }

    private static String stripToNull(String value) {
        return (value == null || value.isBlank()) ? null : value.strip();
    }

    /** {@link AuditEvent} 链式构建器。 */
    public static final class Builder {

        private final String action;
        private String eventId;
        private String traceId;
        private String service;
        private String actor;
        private String resource;
        private String status;
        private Long costMs;
        private Instant occurredAt;
        private final Map<String, Object> payload = new LinkedHashMap<>();

        private Builder(String action) {
            this.action = action;
        }

        public Builder eventId(String eventId) {
            this.eventId = eventId;
            return this;
        }

        public Builder traceId(String traceId) {
            this.traceId = traceId;
            return this;
        }

        public Builder service(String service) {
            this.service = service;
            return this;
        }

        public Builder actor(String actor) {
            this.actor = actor;
            return this;
        }

        public Builder resource(String resource) {
            this.resource = resource;
            return this;
        }

        public Builder status(String status) {
            this.status = status;
            return this;
        }

        public Builder costMs(Long costMs) {
            this.costMs = costMs;
            return this;
        }

        public Builder occurredAt(Instant occurredAt) {
            this.occurredAt = occurredAt;
            return this;
        }

        public Builder putPayload(String key, Object value) {
            this.payload.put(key, value);
            return this;
        }

        public Builder payload(Map<String, Object> entries) {
            this.payload.clear();
            if (entries != null) {
                this.payload.putAll(entries);
            }
            return this;
        }

        public AuditEvent build() {
            return new AuditEvent(
                    this.eventId,
                    this.traceId,
                    this.service,
                    this.actor,
                    this.action,
                    this.resource,
                    this.status,
                    this.costMs,
                    this.occurredAt,
                    this.payload
            );
        }
    }
}
