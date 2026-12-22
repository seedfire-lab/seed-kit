package cn.seedfire.kit.core.event;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import cn.seedfire.kit.core.id.Ulid;

class SeedEventEnvelopeTest {

    record OrderPaidPayload(String payOrderNo, long amountFen, String currency) {
    }

    @Test
    void builderPopulatesDefaultsNormalizesFieldsAndIsolatesMutability() {
        Map<String, String> rawHeaders = new LinkedHashMap<>();
        rawHeaders.put("  tenantId  ", "default");
        rawHeaders.put("replay", "false");
        OrderPaidPayload payload = new OrderPaidPayload("PAY20261221000188", 9900L, "CNY");

        SeedEventEnvelope.Builder<OrderPaidPayload> builder = SeedEventEnvelope.<OrderPaidPayload>builder(
                        "pay.order.paid.v1", "seedpay-backend")
                .aggregateType("  PAYMENT_ORDER  ")
                .aggregateId("  PAY20261221000188  ")
                .traceId("  01JFV9K2M1A2B3C4D5E6F7G8H9  ")
                .headers(rawHeaders)
                .payload(payload);

        SeedEventEnvelope<OrderPaidPayload> envelope = builder.build();

        // Mutating original map and builder after build must not affect built envelope
        rawHeaders.put("tampered", "yes");
        builder.putHeader("afterBuild", "yes");

        assertThat(Ulid.isValid(envelope.eventId())).isTrue();
        assertThat(envelope.eventId()).isEqualTo(envelope.eventId().toUpperCase());
        assertThat(envelope.eventType()).isEqualTo("pay.order.paid.v1");
        assertThat(envelope.source()).isEqualTo("seedpay-backend");
        assertThat(envelope.aggregateType()).isEqualTo("PAYMENT_ORDER");
        assertThat(envelope.aggregateId()).isEqualTo("PAY20261221000188");
        assertThat(envelope.orderingKey()).isEqualTo("PAY20261221000188");
        assertThat(envelope.schemaVersion()).isEqualTo(1);
        assertThat(envelope.occurredAt()).isNotNull();
        assertThat(envelope.deliverAt()).isNull();
        assertThat(envelope.delayed()).isFalse();
        assertThat(envelope.replayed()).isFalse();
        assertThat(envelope.traceId()).isEqualTo("01JFV9K2M1A2B3C4D5E6F7G8H9");
        assertThat(envelope.headers()).containsExactlyInAnyOrderEntriesOf(Map.of(
                "tenantId", "default",
                "replay", "false"));
        assertThat(envelope.header("tenantId")).isEqualTo("default");
        assertThat(envelope.header("missing")).isNull();
        assertThat(envelope.header(null)).isNull();
        assertThat(envelope.payload()).isSameAs(payload);

        assertThatThrownBy(() -> envelope.headers().put("x", "y"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void normalizesLowercaseUlidAndPreservesExplicitOrderingKeyAndDeliverAt() {
        String lowerUlid = Ulid.next().toLowerCase();
        Instant occurred = Instant.parse("2026-12-21T06:50:12.345Z");
        Instant deliver = Instant.parse("2026-12-21T07:00:00Z");

        SeedEventEnvelope<String> envelope = SeedEventEnvelope.<String>builder()
                .eventId("  " + lowerUlid + "  ")
                .eventType("fin.bill_item.issued_v2.v12")
                .source("seed_fin-01")
                .aggregateType("BILL")
                .aggregateId("BILL-001")
                .orderingKey("MERCHANT-88")
                .schemaVersion(2)
                .occurredAt(occurred)
                .deliverAt(deliver)
                .traceId("trace-001")
                .payload("ok")
                .build();

        assertThat(envelope.eventId()).isEqualTo(lowerUlid.toUpperCase());
        assertThat(envelope.orderingKey()).isEqualTo("MERCHANT-88");
        assertThat(envelope.schemaVersion()).isEqualTo(2);
        assertThat(envelope.occurredAt()).isEqualTo(occurred);
        assertThat(envelope.deliverAt()).isEqualTo(deliver);
        assertThat(envelope.delayed()).isTrue();
        assertThat(envelope.headers()).isEmpty();
    }

    @Test
    void withHeadersWithAddedHeadersAndWithHeaderShallowCopyWithoutMutatingOriginal() {
        OrderPaidPayload payload = new OrderPaidPayload("PAY-1", 100L, "CNY");
        SeedEventEnvelope<OrderPaidPayload> original = SeedEventEnvelope.<OrderPaidPayload>builder(
                        "pay.order.paid.v1", "seedpay-backend")
                .aggregateType("PAYMENT_ORDER")
                .aggregateId("PAY-1")
                .traceId("trace-1")
                .putHeader("tenantId", "default")
                .putHeader("replay", "false")
                .payload(payload)
                .build();

        assertThat(original.withAddedHeaders(null)).isSameAs(original);
        assertThat(original.withAddedHeaders(Map.of())).isSameAs(original);

        SeedEventEnvelope<OrderPaidPayload> replayed = original.withAddedHeaders(Map.of(
                SeedEventEnvelope.HEADER_REPLAY, "true",
                SeedEventEnvelope.HEADER_REPLAY_BATCH_ID, "BATCH-20261222"));

        assertThat(replayed).isNotSameAs(original);
        assertThat(replayed.payload()).isSameAs(payload);
        assertThat(replayed.replayed()).isTrue();
        assertThat(replayed.headers()).containsExactlyInAnyOrderEntriesOf(Map.of(
                "tenantId", "default",
                "replay", "true",
                "replayBatchId", "BATCH-20261222"));
        // Original envelope remains untouched
        assertThat(original.replayed()).isFalse();
        assertThat(original.headers()).containsExactlyInAnyOrderEntriesOf(Map.of(
                "tenantId", "default",
                "replay", "false"));

        SeedEventEnvelope<OrderPaidPayload> replaced = replayed.withHeaders(Map.of("env", "prod"));
        assertThat(replaced.headers()).containsExactlyEntriesOf(Map.of("env", "prod"));
        assertThat(replaced.replayed()).isFalse();
        assertThat(replayed.replayed()).isTrue();

        SeedEventEnvelope<OrderPaidPayload> singleAdded = replaced.withHeader("replay", "TRUE");
        assertThat(singleAdded.replayed()).isTrue();
        assertThat(singleAdded.headers()).containsExactlyInAnyOrderEntriesOf(Map.of(
                "env", "prod",
                "replay", "TRUE"));
        assertThat(replaced.replayed()).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "pay.order.paid.v1",
            "pay.refund.succeeded.v2",
            "fin.bill_item.issued_batch.v10",
            "ops.host_agent.alert_fired.v999"
    })
    void acceptsValidFourSegmentEventTypes(String validEventType) {
        SeedEventEnvelope<String> envelope = SeedEventEnvelope.<String>builder(validEventType, "seedpay")
                .aggregateType("ORDER")
                .aggregateId("O1")
                .traceId("T1")
                .payload("{}")
                .build();
        assertThat(envelope.eventType()).isEqualTo(validEventType);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            "   ",
            "pay.order.paid",
            "pay.order.paid.v0",
            "pay.order.paid.v01",
            "Pay.order.paid.v1",
            "pay.order.v1",
            "pay.order.sub.paid.v1",
            "pay.order-1.paid.v1",
            "1pay.order.paid.v1",
            "pay.order.paid.V1"
    })
    void rejectsInvalidEventTypes(String invalidEventType) {
        assertThatThrownBy(() -> SeedEventEnvelope.<String>builder(invalidEventType, "seedpay")
                .aggregateType("ORDER")
                .aggregateId("O1")
                .traceId("T1")
                .payload("{}")
                .build())
                .isInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = { "", "   ", "a", "SeedPay", "-seedpay", "_seedpay", "seed:pay", "seed.pay" })
    void rejectsInvalidSourceSlug(String invalidSource) {
        assertThatThrownBy(() -> SeedEventEnvelope.<String>builder("pay.order.paid.v1", invalidSource)
                .aggregateType("ORDER")
                .aggregateId("O1")
                .traceId("T1")
                .payload("{}")
                .build())
                .isInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "short",
            "01JFV9K2M8X3Q7R5T9W2Y4Z6AI", // 'I' forbidden in Crockford Base32
            "01JFV9K2M8X3Q7R5T9W2Y4Z6AL", // 'L' forbidden
            "01JFV9K2M8X3Q7R5T9W2Y4Z6AO", // 'O' forbidden
            "01JFV9K2M8X3Q7R5T9W2Y4Z6AU", // 'U' forbidden
            "81JFV9K2M8X3Q7R5T9W2Y4Z6A8"  // first char > '7' overflows 48-bit timestamp
    })
    void rejectsInvalidEventId(String invalidEventId) {
        assertThatThrownBy(() -> SeedEventEnvelope.<String>builder("pay.order.paid.v1", "seedpay")
                .eventId(invalidEventId)
                .aggregateType("ORDER")
                .aggregateId("O1")
                .traceId("T1")
                .payload("{}")
                .build())
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void enforcesRequiredFieldsSchemaVersionAndPayloadNonNull() {
        assertThatThrownBy(() -> SeedEventEnvelope.<String>builder("pay.order.paid.v1", "seedpay")
                .aggregateType("   ")
                .aggregateId("O1")
                .traceId("T1")
                .payload("{}")
                .build())
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> SeedEventEnvelope.<String>builder("pay.order.paid.v1", "seedpay")
                .aggregateType("ORDER")
                .aggregateId(null)
                .traceId("T1")
                .payload("{}")
                .build())
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> SeedEventEnvelope.<String>builder("pay.order.paid.v1", "seedpay")
                .aggregateType("ORDER")
                .aggregateId("O1")
                .traceId("  ")
                .payload("{}")
                .build())
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> SeedEventEnvelope.<String>builder("pay.order.paid.v1", "seedpay")
                .aggregateType("ORDER")
                .aggregateId("O1")
                .traceId("T1")
                .schemaVersion(0)
                .payload("{}")
                .build())
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> SeedEventEnvelope.<String>builder("pay.order.paid.v1", "seedpay")
                .aggregateType("ORDER")
                .aggregateId("O1")
                .traceId("T1")
                .payload(null)
                .build())
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void enforcesAllLengthAndHeaderBounds() {
        // Exact max boundaries succeed
        String exact128EventType = "a." + "b".repeat(121) + ".c.v1";
        assertThat(exact128EventType).hasSize(128);

        Map<String, String> exact64Headers = new LinkedHashMap<>();
        for (int i = 0; i < SeedEventEnvelope.MAX_HEADERS_ENTRIES; i++) {
            exact64Headers.put("k" + i, "v".repeat(SeedEventEnvelope.MAX_HEADER_VALUE_LENGTH));
        }
        SeedEventEnvelope<String> maxEnvelope = SeedEventEnvelope.<String>builder(exact128EventType, "a".repeat(64))
                .aggregateType("A".repeat(64))
                .aggregateId("I".repeat(128))
                .orderingKey("O".repeat(128))
                .traceId("T".repeat(64))
                .headers(exact64Headers)
                .payload("ok")
                .build();
        assertThat(maxEnvelope.headers()).hasSize(64);

        // Over max length by 1 fails
        String over129EventType = "a." + "b".repeat(122) + ".c.v1";
        assertThat(over129EventType).hasSize(129);
        assertThatThrownBy(() -> SeedEventEnvelope.<String>builder(over129EventType, "seedpay")
                .aggregateType("ORDER").aggregateId("O1").traceId("T1").payload("ok").build())
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> SeedEventEnvelope.<String>builder("pay.order.paid.v1", "a".repeat(65))
                .aggregateType("ORDER").aggregateId("O1").traceId("T1").payload("ok").build())
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> SeedEventEnvelope.<String>builder("pay.order.paid.v1", "seedpay")
                .aggregateType("A".repeat(65)).aggregateId("O1").traceId("T1").payload("ok").build())
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> SeedEventEnvelope.<String>builder("pay.order.paid.v1", "seedpay")
                .aggregateType("ORDER").aggregateId("I".repeat(129)).traceId("T1").payload("ok").build())
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> SeedEventEnvelope.<String>builder("pay.order.paid.v1", "seedpay")
                .aggregateType("ORDER").aggregateId("O1").orderingKey("O".repeat(129)).traceId("T1").payload("ok").build())
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> SeedEventEnvelope.<String>builder("pay.order.paid.v1", "seedpay")
                .aggregateType("ORDER").aggregateId("O1").traceId("T".repeat(65)).payload("ok").build())
                .isInstanceOf(IllegalArgumentException.class);

        // Header bounds: > 64 entries, blank/null key, key > 64, null value, value > 512, duplicate trimmed key
        assertThatThrownBy(() -> maxEnvelope.withHeader("overflow", "1"))
                .isInstanceOf(IllegalArgumentException.class);

        Map<String, String> nullKeyMap = new HashMap<>();
        nullKeyMap.put(null, "v");
        assertThatThrownBy(() -> maxEnvelope.withHeaders(nullKeyMap))
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> maxEnvelope.withHeaders(Map.of("   ", "v")))
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> maxEnvelope.withHeaders(Map.of("k".repeat(65), "v")))
                .isInstanceOf(IllegalArgumentException.class);

        Map<String, String> nullValMap = new HashMap<>();
        nullValMap.put("k", null);
        assertThatThrownBy(() -> maxEnvelope.withHeaders(nullValMap))
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> maxEnvelope.withHeaders(Map.of("k", "v".repeat(513))))
                .isInstanceOf(IllegalArgumentException.class);

        Map<String, String> dupTrimmed = new LinkedHashMap<>();
        dupTrimmed.put("replay", "true");
        dupTrimmed.put(" replay ", "false");
        assertThatThrownBy(() -> maxEnvelope.withHeaders(dupTrimmed))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> maxEnvelope.withHeaders(Map.of()).withAddedHeaders(dupTrimmed))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void exposesNoJavaBeanGetterMethodsThatCouldPolluteJsonSerialization() {
        for (Method method : SeedEventEnvelope.class.getDeclaredMethods()) {
            if (Modifier.isPublic(method.getModifiers()) && !Modifier.isStatic(method.getModifiers())) {
                assertThat(method.getName())
                        .as("Public instance method must not start with get/is: %s", method.getName())
                        .doesNotStartWith("get")
                        .doesNotStartWith("is");
            }
        }
    }
}
