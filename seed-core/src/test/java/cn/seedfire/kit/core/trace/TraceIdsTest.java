package cn.seedfire.kit.core.trace;

import cn.seedfire.kit.core.id.Ulid;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class TraceIdsTest {

    @Test
    @DisplayName("next() 复用 Ulid 生成 26 位合法 ULID")
    void nextGeneratesValidUlid() {
        String id = TraceIds.next();
        assertThat(Ulid.isValid(id)).isTrue();
        assertThat(TraceIds.isValid(id)).isTrue();
    }

    @Test
    @DisplayName("isValid 接受合法 ULID / W3C 32 位 hex / 下划线连字符标识，拒绝空串、超长与注入字符")
    void isValidChecksFormatAndPreventsInjection() {
        assertThat(TraceIds.isValid("01JQ7Z4X9M2K8P3V6N5R7T8W9Y")).isTrue();
        assertThat(TraceIds.isValid("4bf92f3577b34da6a3ce929d0e0e4736")).isTrue();
        assertThat(TraceIds.isValid("req_2026-12-19_001")).isTrue();
        assertThat(TraceIds.isValid("a".repeat(TraceIds.MAX_LENGTH))).isTrue();

        assertThat(TraceIds.isValid(null)).isFalse();
        assertThat(TraceIds.isValid("")).isFalse();
        assertThat(TraceIds.isValid("   ")).isFalse();
        assertThat(TraceIds.isValid("a".repeat(TraceIds.MAX_LENGTH + 1))).isFalse();
        assertThat(TraceIds.isValid("abc\nforged-log-line")).isFalse();
        assertThat(TraceIds.isValid("abc\r\nforged")).isFalse();
        assertThat(TraceIds.isValid("abc def")).isFalse();
        assertThat(TraceIds.isValid("abc\"quote")).isFalse();
    }

    @Test
    @DisplayName("sanitizeOrNull 与 sanitizeOrGenerate 正确裁剪合法值并丢弃非法值")
    void sanitizeBehaviors() {
        assertThat(TraceIds.sanitizeOrNull("  01JQ7Z4X9M2K8P3V6N5R7T8W9Y  "))
                .isEqualTo("01JQ7Z4X9M2K8P3V6N5R7T8W9Y");
        assertThat(TraceIds.sanitizeOrNull("bad\ninjection")).isNull();
        assertThat(TraceIds.sanitizeOrNull(null)).isNull();

        assertThat(TraceIds.sanitizeOrGenerate("  valid-trace_1 ")).isEqualTo("valid-trace_1");
        String generated = TraceIds.sanitizeOrGenerate("forged\r\nheader");
        assertThat(Ulid.isValid(generated)).isTrue();
    }
}
