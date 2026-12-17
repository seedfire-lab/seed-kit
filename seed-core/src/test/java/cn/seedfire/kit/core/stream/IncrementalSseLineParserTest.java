package cn.seedfire.kit.core.stream;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@link IncrementalSseLineParser} 单元测试。
 */
class IncrementalSseLineParserTest {

    @Test
    @DisplayName("跨 Chunk 切分多字节 UTF-8 汉字零损坏，忽略 [DONE] 并支持事件回调与 byte[] 重载")
    void splitUtf8AcrossChunksAndCallback() {
        List<String> payloads = new ArrayList<>();
        IncrementalSseLineParser parser = new IncrementalSseLineParser(
                IncrementalSseLineParser.DEFAULT_MAX_LINE_BYTES, payloads::add);

        byte[] full = ("data: {\"delta\":\"星火\"}\n\n"
                + "data: {\"usage\":{\"total_tokens\":20}}\n\n"
                + "data: [DONE]\n\n").getBytes(StandardCharsets.UTF_8);
        int splitAt = 18; // 落在「星」字字节中间

        parser.feed(Arrays.copyOfRange(full, 0, splitAt));
        parser.feed(ByteBuffer.wrap(Arrays.copyOfRange(full, splitAt, full.length)));
        parser.finish();

        assertThat(parser.firstChunkNano()).isNotNull();
        assertThat(parser.dataLineCount()).isEqualTo(2L);
        assertThat(parser.overflowedLineCount()).isEqualTo(0L);
        assertThat(parser.lastDataPayload()).isEqualTo("{\"usage\":{\"total_tokens\":20}}");
        assertThat(payloads).containsExactly("{\"delta\":\"星火\"}", "{\"usage\":{\"total_tokens\":20}}");
    }

    @Test
    @DisplayName("支持 CRLF、末尾无换行残留行，以及超长行丢弃计数")
    void crlfTrailingLineAndOverflowGuard() {
        IncrementalSseLineParser parser = new IncrementalSseLineParser(32);

        String stream = "data: " + "x".repeat(50) + "\r\n" // 超出 32B 上限应被安全忽略并计数
                + "event: message\r\n"
                + "data: ok-trailing"; // 无尾换行，由 finish() 冲刷
        parser.feed(stream.getBytes(StandardCharsets.UTF_8));
        parser.finish();

        assertThat(parser.dataLineCount()).isEqualTo(1L);
        assertThat(parser.overflowedLineCount()).isEqualTo(1L);
        assertThat(parser.lastDataPayload()).isEqualTo("ok-trailing");
    }
}
