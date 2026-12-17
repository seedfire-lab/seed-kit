package cn.seedfire.kit.core.enums;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@link Enums} 单元测试。
 */
class EnumsTest {

    enum SampleMode {
        FAST, SAFE
    }

    @Test
    @DisplayName("精确解析枚举并自动去除首尾空白，空串与 null 返回 null")
    void parseExact() {
        assertThat(Enums.parse(SampleMode.class, "FAST", "mode")).isEqualTo(SampleMode.FAST);
        assertThat(Enums.parse(SampleMode.class, "  SAFE  ", "mode")).isEqualTo(SampleMode.SAFE);
        assertThat(Enums.parse(SampleMode.class, null, "mode")).isNull();
        assertThat(Enums.parse(SampleMode.class, "   ", "mode")).isNull();
    }

    @Test
    @DisplayName("非法值快速失败并包含字段名与允许值清单")
    void parseInvalidFailsFast() {
        assertThatThrownBy(() -> Enums.parse(SampleMode.class, "UNKNOWN", "run_mode"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("run_mode")
                .hasMessageContaining("UNKNOWN")
                .hasMessageContaining("FAST")
                .hasMessageContaining("SAFE");
    }

    @Test
    @DisplayName("忽略大小写解析与默认值回退")
    void parseIgnoreCaseAndDefault() {
        assertThat(Enums.parseIgnoreCase(SampleMode.class, "fast", "mode")).isEqualTo(SampleMode.FAST);
        assertThat(Enums.parseIgnoreCase(SampleMode.class, " Safe ", "mode")).isEqualTo(SampleMode.SAFE);
        assertThat(Enums.parseIgnoreCase(SampleMode.class, "", "mode")).isNull();
        assertThatThrownBy(() -> Enums.parseIgnoreCase(SampleMode.class, "bad", "mode"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("mode");

        assertThat(Enums.parseOrDefault(SampleMode.class, "SAFE", SampleMode.FAST)).isEqualTo(SampleMode.SAFE);
        assertThat(Enums.parseOrDefault(SampleMode.class, "NOPE", SampleMode.FAST)).isEqualTo(SampleMode.FAST);
        assertThat(Enums.parseOrDefault(SampleMode.class, null, SampleMode.FAST)).isEqualTo(SampleMode.FAST);
    }
}
