package cn.seedfire.kit.core.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.lang.reflect.Method;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import cn.seedfire.kit.core.id.Ulid;

class AuditEventTest {

    enum SampleOutcome {
        OK, DENIED
    }

    @Test
    void builderGeneratesDefaultsAcceptsImmutableScalarsAndFreezesPayload() {
        UUID reqUuid = UUID.randomUUID();
        Instant ts = Instant.ofEpochSecond(1_700_000_000L);
        Map<String, Object> mutableSource = new LinkedHashMap<>();
        mutableSource.put("str", "hello");
        mutableSource.put("intVal", 42);
        mutableSource.put("longVal", 100L);
        mutableSource.put("doubleVal", 3.14d);
        mutableSource.put("floatVal", 1.5f);
        mutableSource.put("shortVal", (short) 7);
        mutableSource.put("byteVal", (byte) 1);
        mutableSource.put("bigInt", BigInteger.TEN);
        mutableSource.put("bigDec", new BigDecimal("12.30"));
        mutableSource.put("boolVal", true);
        mutableSource.put("instantVal", ts);
        mutableSource.put("uuidVal", reqUuid);
        mutableSource.put("enumVal", SampleOutcome.OK);
        mutableSource.put("nullVal", null);

        AuditEvent event = AuditEvent.builder("  ROUTE_UPDATE  ")
                .actor("  admin ")
                .resource("  seednotify  ")
                .status("  SUCCESS ")
                .costMs(15L)
                .payload(mutableSource)
                .build();

        // Subsequent mutation of caller's map must not affect frozen payload
        mutableSource.put("str", "mutated");

        assertThat(Ulid.isValid(event.eventId())).isTrue();
        assertThat(event.traceId()).isNull();
        assertThat(event.service()).isNull();
        assertThat(event.actor()).isEqualTo("admin");
        assertThat(event.action()).isEqualTo("ROUTE_UPDATE");
        assertThat(event.resource()).isEqualTo("seednotify");
        assertThat(event.status()).isEqualTo("SUCCESS");
        assertThat(event.costMs()).isEqualTo(15L);
        assertThat(event.occurredAt()).isNotNull();
        assertThat(event.payload().get("str")).isEqualTo("hello");
        assertThat(event.payload().get("nullVal")).isNull();
        assertThat(event.payload()).containsKey("nullVal");
        assertThat(event.payload().get("enumVal")).isEqualTo(SampleOutcome.OK);

        assertThatThrownBy(() -> event.payload().put("extra", "nope"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void copyHelpersPreserveIdentityAndUpdateTargetFields() {
        Instant occurred = Instant.ofEpochSecond(1_700_000_000L);
        AuditEvent base = AuditEvent.builder("USER_LOGIN")
                .eventId("01JQ7Z4X9M2K8P3V6N5R7T8W9Y")
                .occurredAt(occurred)
                .putPayload("ip", "127.0.0.1")
                .build();

        AuditEvent enriched = base.withTraceIdAndService("trace-001", "seednotify-backend");
        assertThat(enriched.eventId()).isEqualTo(base.eventId());
        assertThat(enriched.occurredAt()).isEqualTo(occurred);
        assertThat(enriched.traceId()).isEqualTo("trace-001");
        assertThat(enriched.service()).isEqualTo("seednotify-backend");
        assertThat(enriched.payload()).containsEntry("ip", "127.0.0.1");

        AuditEvent sanitized = enriched.withPayload(Map.of("ip", "127.0.0.***"));
        assertThat(sanitized.traceId()).isEqualTo("trace-001");
        assertThat(sanitized.payload()).containsEntry("ip", "127.0.0.***");
        assertThat(sanitized.withPayload(null).payload()).isEmpty();
    }

    @Test
    void rejectsInvalidActionNegativeCostMsMutablePayloadValuesAndOversizedPayload() {
        assertThatThrownBy(() -> AuditEvent.builder("   ").build())
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AuditEvent.builder(null).build())
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AuditEvent.builder("OP").costMs(-1L).build())
                .isInstanceOf(IllegalArgumentException.class);

        // Mutable containers, arrays, Atomic*, Date, and POJOs must be rejected
        assertThatThrownBy(() -> AuditEvent.builder("OP").putPayload("nested", Map.of("k", "v")).build())
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AuditEvent.builder("OP").putPayload("list", List.of("a")).build())
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AuditEvent.builder("OP").putPayload("arr", new String[] { "a" }).build())
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AuditEvent.builder("OP").putPayload("atomic", new AtomicInteger(1)).build())
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AuditEvent.builder("OP").putPayload("date", new Date()).build())
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AuditEvent.builder("OP").putPayload("nanD", Double.NaN).build())
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AuditEvent.builder("OP").putPayload("infD", Double.POSITIVE_INFINITY).build())
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AuditEvent.builder("OP").putPayload("nanF", Float.NaN).build())
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AuditEvent.builder("OP").putPayload("infF", Float.NEGATIVE_INFINITY).build())
                .isInstanceOf(IllegalArgumentException.class);

        // Single string length boundary: 4096 allowed, 4097 rejected
        assertThat(AuditEvent.builder("OP")
                .putPayload("okStr", "a".repeat(AuditEvent.MAX_PAYLOAD_STRING_CHARS))
                .build().payload().get("okStr")).isEqualTo("a".repeat(AuditEvent.MAX_PAYLOAD_STRING_CHARS));
        assertThatThrownBy(() -> AuditEvent.builder("OP")
                .putPayload("tooLong", "a".repeat(AuditEvent.MAX_PAYLOAD_STRING_CHARS + 1))
                .build())
                .isInstanceOf(IllegalArgumentException.class);

        // Blank key and duplicate trimmed key rejected
        assertThatThrownBy(() -> AuditEvent.builder("OP").putPayload("  ", "v").build())
                .isInstanceOf(IllegalArgumentException.class);
        Map<String, Object> dupKeys = new LinkedHashMap<>();
        dupKeys.put("k", "v1");
        dupKeys.put(" k ", "v2");
        assertThatThrownBy(() -> AuditEvent.builder("OP").payload(dupKeys).build())
                .isInstanceOf(IllegalArgumentException.class);

        // Boundary: 64 entries allowed, 65 entries rejected
        Map<String, Object> exactly64 = new LinkedHashMap<>();
        for (int i = 0; i < AuditEvent.MAX_PAYLOAD_ENTRIES; i++) {
            exactly64.put("k" + i, i);
        }
        assertThat(AuditEvent.builder("OP").payload(exactly64).build().payload()).hasSize(64);

        exactly64.put("k64", 64);
        assertThatThrownBy(() -> AuditEvent.builder("OP").payload(exactly64).build())
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void exposesNoJavaBeanGettersThatPolluteJsonSerialization() {
        var beanAccessors = Arrays.stream(AuditEvent.class.getDeclaredMethods())
                .filter(m -> java.lang.reflect.Modifier.isPublic(m.getModifiers())
                        && !java.lang.reflect.Modifier.isStatic(m.getModifiers()))
                .map(Method::getName)
                .filter(name -> name.matches("^(get|is)[A-Z].*"))
                .toList();
        assertThat(beanAccessors).isEmpty();
    }
}
