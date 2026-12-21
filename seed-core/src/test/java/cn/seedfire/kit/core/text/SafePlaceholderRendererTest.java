package cn.seedfire.kit.core.text;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

class SafePlaceholderRendererTest {

    @Test
    void rendersPlainTextWithAndWithoutMasking() {
        SafePlaceholderRenderer.RenderResult masked = SafePlaceholderRenderer.renderPlainText(
                "验证码 ${code}，${minutes} 分钟内有效",
                List.of("code", "minutes"),
                Map.of("code", "849201", "minutes", 5),
                true);
        assertThat(masked.renderedText()).isEqualTo("验证码 849201，5 分钟内有效");
        assertThat(masked.maskedText()).isEqualTo("验证码 ***，*** 分钟内有效");

        SafePlaceholderRenderer.RenderResult unmasked = SafePlaceholderRenderer.renderPlainText(
                "账单 ${billNo} 已生成",
                List.of("billNo"),
                Map.of("billNo", "FIN-2026-001"),
                false);
        assertThat(unmasked.renderedText()).isEqualTo("账单 FIN-2026-001 已生成");
        assertThat(unmasked.maskedText()).isEqualTo(unmasked.renderedText());
    }

    @Test
    void escapesHtmlToPreventXss() {
        SafePlaceholderRenderer.RenderResult res = SafePlaceholderRenderer.renderHtml(
                "<p>Hello ${user}</p>",
                List.of("user"),
                Map.of("user", "<script>alert(\"x\" & 'y')</script>"),
                false);
        assertThat(res.renderedText())
                .isEqualTo("<p>Hello &lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;</p>");
    }

    @Test
    void safelyHandlesDollarBackslashAndNestedPlaceholdersWithoutDoubleExpansion() {
        SafePlaceholderRenderer.RenderResult res = SafePlaceholderRenderer.renderPlainText(
                "Price=${price}, Path=${path}, Echo=${echo}",
                List.of("price", "path", "echo", "secret"),
                Map.of(
                        "price", "$100 ($0/$1)",
                        "path", "C:\\temp\\seed",
                        "echo", "${secret}",
                        "secret", "TOP_SECRET"),
                true);
        assertThat(res.renderedText()).isEqualTo("Price=$100 ($0/$1), Path=C:\\temp\\seed, Echo=${secret}");
        assertThat(res.maskedText()).isEqualTo("Price=***, Path=***, Echo=***");
    }

    @Test
    void rejectsDisallowedVariablesAndMissingValues() {
        assertThatThrownBy(() -> SafePlaceholderRenderer.renderPlainText(
                "Hello ${admin}",
                List.of("user"),
                Map.of("admin", "root"),
                false))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("admin");

        assertThatThrownBy(() -> SafePlaceholderRenderer.renderPlainText(
                "Hello ${user}",
                List.of("user"),
                Map.of(),
                false))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("user");

        assertThatThrownBy(() -> SafePlaceholderRenderer.renderPlainText(
                "Hello ${user}",
                null,
                Map.of("user", "alice"),
                false))
                .isInstanceOf(NullPointerException.class);
    }
}
