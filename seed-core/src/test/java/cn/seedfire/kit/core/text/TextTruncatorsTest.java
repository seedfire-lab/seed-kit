package cn.seedfire.kit.core.text;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@link TextTruncators} 单元测试。
 */
class TextTruncatorsTest {

    @Test
    @DisplayName("UTF-8 字节截断不切碎 3 字节中文与 4 字节 Emoji")
    void utf8SafePrefixLengthAndTruncate() {
        byte[] chinese = "星火智枢".getBytes(StandardCharsets.UTF_8); // 4 * 3 = 12 bytes
        assertThat(TextTruncators.utf8SafePrefixLength(chinese, 0)).isEqualTo(0);
        assertThat(TextTruncators.utf8SafePrefixLength(chinese, -5)).isEqualTo(0);
        assertThat(TextTruncators.utf8SafePrefixLength(chinese, 2)).isEqualTo(0);
        assertThat(TextTruncators.utf8SafePrefixLength(chinese, 3)).isEqualTo(3);
        assertThat(TextTruncators.utf8SafePrefixLength(chinese, 5)).isEqualTo(3);
        assertThat(TextTruncators.truncateUtf8(chinese, 5)).isEqualTo("星");
        assertThat(TextTruncators.truncateUtf8(chinese, 12)).isEqualTo("星火智枢");

        byte[] emoji = "A🚀B".getBytes(StandardCharsets.UTF_8); // 1 + 4 + 1 = 6 bytes
        assertThat(TextTruncators.truncateUtf8(emoji, 3)).isEqualTo("A");
        assertThat(TextTruncators.truncateUtf8(emoji, 5)).isEqualTo("A🚀");
        assertThat(TextTruncators.truncateUtf8(null, 10)).isNull();
    }

    @Test
    @DisplayName("字符串截断不切断 UTF-16 代理对")
    void truncateProtectsSurrogatePairs() {
        String s = "ab🚀cd"; // length = 2 + 2 + 2 = 6
        assertThat(TextTruncators.truncate(s, 3)).isEqualTo("ab");
        assertThat(TextTruncators.truncate(s, 4)).isEqualTo("ab🚀");
        assertThat(TextTruncators.truncate(s, 0)).isEqualTo("");
        assertThat(TextTruncators.truncate(s, -1)).isEqualTo("");
        assertThat(TextTruncators.truncate(null, 5)).isNull();
    }
}
