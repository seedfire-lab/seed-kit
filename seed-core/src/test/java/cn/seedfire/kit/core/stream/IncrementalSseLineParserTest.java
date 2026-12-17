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
    @DisplayName("支持单独 CR、跨 Chunk CRLF，以及按 SSE 规范仅剥离单个前导空格并保留有效空白")
    void standaloneCrCrossChunkCrlfAndSingleSpaceStripping() {
        List<String> payloads = new ArrayList<>();
        IncrementalSseLineParser parser = new IncrementalSseLineParser(64, payloads::add);

        // 1. 单独 \r 作为行结束符
        parser.feed("data: hello\rdata:  leading-and-trailing  \r".getBytes(StandardCharsets.UTF_8));
        // 2. 跨 Chunk 的 \r\n 不应多刷出空行或吞掉下一行
        parser.feed("data:third\r".getBytes(StandardCharsets.UTF_8));
        parser.feed("\ndata: fourth\n".getBytes(StandardCharsets.UTF_8));
        parser.finish();

        assertThat(payloads).containsExactly("hello", " leading-and-trailing  ", "third", "fourth");
        assertThat(parser.dataLineCount()).isEqualTo(4L);
    }

    @Test
    @DisplayName("恰好等于 maxLineBytes 正常解析，跨 Chunk 超长行安全丢弃并计数")
    void exactMaxLineBytesAndCrossChunkOverflow() {
        IncrementalSseLineParser parser = new IncrementalSseLineParser(16);

        // "data: 0123456789" 恰好 16 字节 -> 应完整保留
        parser.feed("data: 0123456789\n".getBytes(StandardCharsets.UTF_8));
        // 跨 Chunk 超过 16 字节 -> 应丢弃并计数 +1
        parser.feed("data: 1234567890".getBytes(StandardCharsets.UTF_8));
        parser.feed("overflow\r\n".getBytes(StandardCharsets.UTF_8));
        // 末尾无换行残留行
        parser.feed("data: tail".getBytes(StandardCharsets.UTF_8));
        parser.finish();

        assertThat(parser.dataLineCount()).isEqualTo(2L);
        assertThat(parser.overflowedLineCount()).isEqualTo(1L);
        assertThat(parser.lastDataPayload()).isEqualTo("tail");
    }
}
