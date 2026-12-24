package cn.seedfire.kit.core.text;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@link TextNormalizers} 单元测试。
 */
class TextNormalizersTest {

    @Test
    @DisplayName("removeInvisible 移除零宽与方向标记等不可见字符，同时保留换行、回车、制表符与常规空格")
    void removeInvisiblePreservesLineWhitespace() {
        String dirty = "\uFEFF张三\u200B地址：\t北京市\u200E朝阳区\r\n第二行\u0000备注 🚀";
        assertThat(TextNormalizers.removeInvisible(dirty))
                .isEqualTo("张三地址：\t北京市朝阳区\r\n第二行备注 🚀");
    }

    @Test
    @DisplayName("removeAllControlChars 连同换行、回车、制表符一并清除，保留常规空格与 Emoji")
    void removeAllControlCharsStripsWhitespaceControls() {
        String dirty = "\uFEFFORD-2026\t\r\n 13800138000\u200B\u200E\u0007 🚀";
        assertThat(TextNormalizers.removeAllControlChars(dirty))
                .isEqualTo("ORD-2026 13800138000 🚀");
    }

    @Test
    @DisplayName("null、空串与无命中输入零分配原样返回")
    void nullEmptyAndFastPath() {
        assertThat(TextNormalizers.removeInvisible(null)).isNull();
        assertThat(TextNormalizers.removeAllControlChars(null)).isNull();
        assertThat(TextNormalizers.removeInvisible("")).isEmpty();
        assertThat(TextNormalizers.removeAllControlChars("")).isEmpty();

        String cleanMultiLine = "第一行\n第二行\t内容";
        assertThat(TextNormalizers.removeInvisible(cleanMultiLine)).isSameAs(cleanMultiLine);

        String cleanSingleLine = "SeedKit 0.5.1 星火";
        assertThat(TextNormalizers.removeAllControlChars(cleanSingleLine)).isSameAs(cleanSingleLine);
    }
}
