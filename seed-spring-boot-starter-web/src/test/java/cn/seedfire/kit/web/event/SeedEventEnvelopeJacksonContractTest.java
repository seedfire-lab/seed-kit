package cn.seedfire.kit.web.event;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import cn.seedfire.kit.core.event.SeedEventEnvelope;
import cn.seedfire.kit.core.id.Ulid;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.exc.MismatchedInputException;
import tools.jackson.databind.exc.UnrecognizedPropertyException;
import tools.jackson.databind.exc.ValueInstantiationException;
import tools.jackson.databind.json.JsonMapper;

/**
 * 基于真实 Jackson 3 {@link JsonMapper} 的 {@link SeedEventEnvelope} 序列化与入站反序列化契约测试。
 *
 * <p>位于 {@code starter-web} 测试源码中，在不破坏 {@code seed-core} 零编译依赖红线的前提下，
 * 实测 12 字段无污染序列化、{@code JsonNode} 原生嵌套透传以及入站缺省必填字段的 fail-fast 拒收语义。
 */
class SeedEventEnvelopeJacksonContractTest {

    private static final ObjectMapper JSON = JsonMapper.builder().build();

    record OrderPaidPayload(String payOrderNo, long amountFen, String currency) {
    }

    @Test
    void serializesExactTwelveFieldsAndRoundTripsTypedDtoAndJsonNode() {
        Instant occurredAt = Instant.parse("2026-12-22T06:50:12.345Z");
        SeedEventEnvelope<OrderPaidPayload> original = SeedEventEnvelope.<OrderPaidPayload>builder(
                        "pay.order.paid.v1", "seedpay-backend")
                .eventId(Ulid.next())
                .aggregateType("PAYMENT_ORDER")
                .aggregateId("PAY20261222000188")
                .occurredAt(occurredAt)
                .traceId("01JFV9K2M1A2B3C4D5E6F7G8H9")
                .putHeader("tenantId", "default")
                .putHeader("replay", "false")
                .payload(new OrderPaidPayload("PAY20261222000188", 9900L, "CNY"))
                .build();

        String json = JSON.writeValueAsString(original);
        JsonNode root = JSON.readTree(json);

        assertThat(root.propertyNames()).containsExactlyInAnyOrder(
                "eventId", "eventType", "source", "aggregateType", "aggregateId", "orderingKey",
                "schemaVersion", "occurredAt", "deliverAt", "traceId", "headers", "payload");
        assertThat(root.get("payload").isObject()).isTrue();
        assertThat(root.get("payload").get("amountFen").asLong()).isEqualTo(9900L);

        // 1. Typed DTO round-trip
        SeedEventEnvelope<OrderPaidPayload> typedRestored =
                JSON.readValue(json, new TypeReference<SeedEventEnvelope<OrderPaidPayload>>() { });
        assertThat(typedRestored).isEqualTo(original);

        // 2. Hub JsonNode round-trip (nested JSON object, zero double-escaped string)
        SeedEventEnvelope<JsonNode> hubRestored =
                JSON.readValue(json, new TypeReference<SeedEventEnvelope<JsonNode>>() { });
        assertThat(hubRestored.eventId()).isEqualTo(original.eventId());
        assertThat(hubRestored.payload().isObject()).isTrue();
        assertThat(hubRestored.payload().get("payOrderNo").asString()).isEqualTo("PAY20261222000188");
    }

    @Test
    void inboundDeserializationRejectsMissingRequiredFieldsWithoutSilentFallback() {
        String validEventId = Ulid.next();

        // Missing eventId (or typo eventID) MUST fail rather than fabricating a new ULID
        String missingEventId = """
                {
                  "eventID": "%s",
                  "eventType": "pay.order.paid.v1",
                  "source": "seedpay-backend",
                  "aggregateType": "PAYMENT_ORDER",
                  "aggregateId": "PAY-1",
                  "orderingKey": "PAY-1",
                  "schemaVersion": 1,
                  "occurredAt": "2026-12-22T06:50:12Z",
                  "deliverAt": null,
                  "traceId": "trace-1",
                  "headers": {},
                  "payload": {"amountFen": 100}
                }
                """.formatted(validEventId);
        assertThatThrownBy(() -> JSON.readValue(missingEventId, new TypeReference<SeedEventEnvelope<JsonNode>>() { }))
                .isInstanceOf(ValueInstantiationException.class)
                .hasRootCauseInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("eventId");

        // Missing occurredAt MUST fail rather than silently stamping server Instant.now()
        String missingOccurredAt = """
                {
                  "eventId": "%s",
                  "eventType": "pay.order.paid.v1",
                  "source": "seedpay-backend",
                  "aggregateType": "PAYMENT_ORDER",
                  "aggregateId": "PAY-1",
                  "orderingKey": "PAY-1",
                  "schemaVersion": 1,
                  "traceId": "trace-1",
                  "headers": {},
                  "payload": {"amountFen": 100}
                }
                """.formatted(validEventId);
        assertThatThrownBy(() -> JSON.readValue(missingOccurredAt, new TypeReference<SeedEventEnvelope<JsonNode>>() { }))
                .isInstanceOf(ValueInstantiationException.class)
                .hasRootCauseInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("occurredAt");

        // Missing orderingKey MUST fail in strict canonical constructor
        String missingOrderingKey = """
                {
                  "eventId": "%s",
                  "eventType": "pay.order.paid.v1",
                  "source": "seedpay-backend",
                  "aggregateType": "PAYMENT_ORDER",
                  "aggregateId": "PAY-1",
                  "schemaVersion": 1,
                  "occurredAt": "2026-12-22T06:50:12Z",
                  "traceId": "trace-1",
                  "headers": {},
                  "payload": {"amountFen": 100}
                }
                """.formatted(validEventId);
        assertThatThrownBy(() -> JSON.readValue(missingOrderingKey, new TypeReference<SeedEventEnvelope<JsonNode>>() { }))
                .isInstanceOf(ValueInstantiationException.class)
                .hasRootCauseInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("orderingKey");

        // Missing schemaVersion or schemaVersion > SMALLINT max (32767) MUST fail
        String missingSchemaVersion = """
                {
                  "eventId": "%s",
                  "eventType": "pay.order.paid.v1",
                  "source": "seedpay-backend",
                  "aggregateType": "PAYMENT_ORDER",
                  "aggregateId": "PAY-1",
                  "orderingKey": "PAY-1",
                  "occurredAt": "2026-12-22T06:50:12Z",
                  "traceId": "trace-1",
                  "headers": {},
                  "payload": {"amountFen": 100}
                }
                """.formatted(validEventId);
        assertThatThrownBy(() -> JSON.readValue(missingSchemaVersion, new TypeReference<SeedEventEnvelope<JsonNode>>() { }))
                .isInstanceOf(MismatchedInputException.class);

        String overflowSchemaVersion = """
                {
                  "eventId": "%s",
                  "eventType": "pay.order.paid.v1",
                  "source": "seedpay-backend",
                  "aggregateType": "PAYMENT_ORDER",
                  "aggregateId": "PAY-1",
                  "orderingKey": "PAY-1",
                  "schemaVersion": 40000,
                  "occurredAt": "2026-12-22T06:50:12Z",
                  "traceId": "trace-1",
                  "headers": {},
                  "payload": {"amountFen": 100}
                }
                """.formatted(validEventId);
        assertThatThrownBy(() -> JSON.readValue(overflowSchemaVersion, new TypeReference<SeedEventEnvelope<JsonNode>>() { }))
                .isInstanceOf(ValueInstantiationException.class)
                .hasRootCauseInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("schemaVersion");

        // Strict hub mapper enabling FAIL_ON_UNKNOWN_PROPERTIES catches misspelled optional fields like deliver_at
        ObjectMapper strictHubMapper = JsonMapper.builder()
                .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .build();
        String typoDeliverAt = """
                {
                  "eventId": "%s",
                  "eventType": "pay.order.paid.v1",
                  "source": "seedpay-backend",
                  "aggregateType": "PAYMENT_ORDER",
                  "aggregateId": "PAY-1",
                  "orderingKey": "PAY-1",
                  "schemaVersion": 1,
                  "occurredAt": "2026-12-22T06:50:12Z",
                  "deliver_at": "2026-12-22T07:00:00Z",
                  "traceId": "trace-1",
                  "headers": {},
                  "payload": {"amountFen": 100}
                }
                """.formatted(validEventId);
        assertThatThrownBy(() -> strictHubMapper.readValue(
                typoDeliverAt, new TypeReference<SeedEventEnvelope<JsonNode>>() { }))
                .isInstanceOf(UnrecognizedPropertyException.class);
    }

    @Test
    void publishBatchPerItemJsonNodeBindingIsolatesMalformedItems() {
        String validId = Ulid.next();
        String batchJson = """
                [
                  {
                    "eventId": "%s",
                    "eventType": "pay.order.paid.v1",
                    "source": "seedpay-backend",
                    "aggregateType": "PAYMENT_ORDER",
                    "aggregateId": "PAY-1",
                    "orderingKey": "PAY-1",
                    "schemaVersion": 1,
                    "occurredAt": "2026-12-22T06:50:12Z",
                    "traceId": "trace-1",
                    "headers": {},
                    "payload": {"amountFen": 100}
                  },
                  {
                    "eventType": "pay.order.paid.v1",
                    "source": "seedpay-backend",
                    "aggregateType": "PAYMENT_ORDER",
                    "aggregateId": "PAY-2",
                    "orderingKey": "PAY-2",
                    "schemaVersion": 1,
                    "occurredAt": "2026-12-22T06:50:12Z",
                    "traceId": "trace-2",
                    "payload": {"amountFen": 200}
                  },
                  {
                    "eventId": "%s",
                    "eventType": "pay.order.paid.v1",
                    "source": "seedpay-backend",
                    "aggregateType": "PAYMENT_ORDER",
                    "aggregateId": "PAY-3",
                    "orderingKey": "PAY-3",
                    "occurredAt": "2026-12-22T06:50:12Z",
                    "traceId": "trace-3",
                    "payload": {"amountFen": 300}
                  }
                ]
                """.formatted(validId, Ulid.next());

        List<JsonNode> nodes = JSON.readValue(batchJson, new TypeReference<List<JsonNode>>() { });
        List<SeedEventEnvelope<JsonNode>> accepted = new ArrayList<>();
        int rejectedCount = 0;

        for (JsonNode node : nodes) {
            try {
                SeedEventEnvelope<JsonNode> envelope = JSON.treeToValue(node,
                        JSON.getTypeFactory().constructParametricType(SeedEventEnvelope.class, JsonNode.class));
                accepted.add(envelope);
            } catch (RuntimeException ex) {
                rejectedCount++;
            }
        }

        assertThat(accepted).hasSize(1);
        assertThat(accepted.get(0).eventId()).isEqualTo(validId);
        assertThat(rejectedCount).isEqualTo(2);
    }
}
