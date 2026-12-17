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
    @DisplayName("精确解析枚举并剥离 ASCII 与全角 Unicode 空白，空串与 null 返回 null")
    void parseExact() {
        assertThat(Enums.parse(SampleMode.class, "FAST")).isEqualTo(SampleMode.FAST);
        assertThat(Enums.parse(SampleMode.class, "  SAFE  ", "mode")).isEqualTo(SampleMode.SAFE);
        assertThat(Enums.parse(SampleMode.class, "\u3000FAST\u3000", "mode")).isEqualTo(SampleMode.FAST);
        assertThat(Enums.parse(SampleMode.class, null, "mode")).isNull();
        assertThat(Enums.parse(SampleMode.class, "   \u3000  ", "mode")).isNull();
    }

    @Test
    @DisplayName("非法值快速失败并包含字段名与允许值清单，type 为 null 抛出 NPE")
    void parseInvalidFailsFast() {
        assertThatThrownBy(() -> Enums.parse(SampleMode.class, "UNKNOWN", "run_mode"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("run_mode")
                .hasMessageContaining("UNKNOWN")
                .hasMessageContaining("FAST")
                .hasMessageContaining("SAFE");

        assertThatThrownBy(() -> Enums.parse(null, "FAST", "mode"))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    @DisplayName("忽略大小写解析、Optional 查找与默认值回退")
    void parseIgnoreCaseFindAndDefault() {
        assertThat(Enums.parseIgnoreCase(SampleMode.class, "fast", "mode")).isEqualTo(SampleMode.FAST);
        assertThat(Enums.parseIgnoreCase(SampleMode.class, "\u3000Safe ", "mode")).isEqualTo(SampleMode.SAFE);
        assertThat(Enums.parseIgnoreCase(SampleMode.class, "", "mode")).isNull();
        assertThatThrownBy(() -> Enums.parseIgnoreCase(SampleMode.class, "bad", "mode"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("mode");

        assertThat(Enums.find(SampleMode.class, "FAST")).contains(SampleMode.FAST);
        assertThat(Enums.find(SampleMode.class, "NOPE")).isEmpty();
        assertThat(Enums.findIgnoreCase(SampleMode.class, "safe")).contains(SampleMode.SAFE);
        assertThat(Enums.findIgnoreCase(SampleMode.class, "nope")).isEmpty();

        assertThat(Enums.parseOrDefault(SampleMode.class, "SAFE", SampleMode.FAST)).isEqualTo(SampleMode.SAFE);
        assertThat(Enums.parseOrDefault(SampleMode.class, "NOPE", SampleMode.FAST)).isEqualTo(SampleMode.FAST);
        assertThat(Enums.parseOrDefault(SampleMode.class, null, SampleMode.FAST)).isEqualTo(SampleMode.FAST);
    }
}
