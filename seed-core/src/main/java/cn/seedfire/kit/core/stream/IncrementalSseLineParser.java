package cn.seedfire.kit.core.stream;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.function.Consumer;

/**
 * 轻量级、跨 Chunk 与多字节 UTF-8 安全的增量 SSE（Server-Sent Events）{@code data:} 行提取器（单流使用，非线程安全）。
 *
 * <p>核心特性：
 * <ul>
 *   <li><b>有界内存</b>：不缓存完整响应正文，仅维护当前未结束行缓冲（默认上限 64KB，防无换行大流引发 OOM）；</li>
 *   <li><b>完整行结束符支持</b>：遵循 WHATWG SSE 规范，支持 {@code CRLF}、{@code LF} 与单独 {@code CR}；</li>
 *   <li><b>跨 Chunk UTF-8 安全</b>：字节原样累积直到行结束再整行按 UTF-8 解码，杜绝多字节字符被切分乱码；</li>
 *   <li><b>TTFT 打点</b>：首个非空分块到达时记录 {@link System#nanoTime()}；</li>
 *   <li><b>标准 {@code data:} 剥离</b>：仅移除冒号后的单个可选前导空格，保留载荷内部及末尾有效空白；自动跳过 {@code [DONE]} 终止行。</li>
 * </ul>
 *
 * <p><b>适用边界</b>：本类聚焦低开销逐行提取 {@code data:} 载荷（如 AI 流式代理统计与末尾 {@code usage} 捕获），
 * <b>不是</b>完整 SSE 事件解析器——不按空行聚合多行 {@code data:}，也不解析 {@code event:} / {@code id:} / {@code retry:} 字段。
 *
 * <p><b>注意</b>：{@link #feed(ByteBuffer)} 会消费并推进传入 {@code ByteBuffer} 的 {@code position}，
 * 若需保留原缓冲区读指针，调用方请传入 {@link ByteBuffer#asReadOnlyBuffer()} 或 {@link ByteBuffer#slice()}。
 */
public class IncrementalSseLineParser {

    /** 默认单行最大缓冲字节数（64KB）。 */
    public static final int DEFAULT_MAX_LINE_BYTES = 65_536;

    private final int maxLineBytes;
    private final Consumer<String> dataLineConsumer;
    private final ByteArrayOutputStream lineBuffer = new ByteArrayOutputStream(256);

    private boolean lineOverflowed;
    private boolean prevCr;
    private Long firstChunkNano;
    private String lastDataPayload;
    private long dataLineCount;
    private long overflowedLineCount;

    /** 使用默认 64KB 单行上限构建解析器。 */
    public IncrementalSseLineParser() {
        this(DEFAULT_MAX_LINE_BYTES, null);
    }

    /** 使用自定义单行上限构建解析器。 */
    public IncrementalSseLineParser(int maxLineBytes) {
        this(maxLineBytes, null);
    }

    /**
     * 使用自定义单行上限与可选 {@code data:} 载荷回调构建解析器。
     *
     * @param maxLineBytes     单行最大字节数（须 {@code > 0}）
     * @param dataLineConsumer 每解析出一条非 {@code [DONE]} 的 {@code data:} 载荷时触发（可为 {@code null}）
     */
    public IncrementalSseLineParser(int maxLineBytes, Consumer<String> dataLineConsumer) {
        if (maxLineBytes <= 0) {
            throw new IllegalArgumentException("maxLineBytes must be positive: " + maxLineBytes);
        }
        this.maxLineBytes = maxLineBytes;
        this.dataLineConsumer = dataLineConsumer;
    }

    /** 消费一段字节数组。 */
    public void feed(byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return;
        }
        feed(bytes, 0, bytes.length);
    }

    /** 消费字节数组的指定区间。 */
    public void feed(byte[] bytes, int offset, int length) {
        if (bytes == null || length <= 0) {
            return;
        }
        feed(ByteBuffer.wrap(bytes, offset, length));
    }

    /** 消费一段字节分块。 */
    public void feed(ByteBuffer readOnlySlice) {
        if (readOnlySlice == null || !readOnlySlice.hasRemaining()) {
            return;
        }
        if (firstChunkNano == null) {
            firstChunkNano = System.nanoTime();
        }
        while (readOnlySlice.hasRemaining()) {
            byte b = readOnlySlice.get();
            if (b == '\n') {
                if (prevCr) {
                    prevCr = false;
                    continue;
                }
                flushCurrentLine();
            } else if (b == '\r') {
                flushCurrentLine();
                prevCr = true;
            } else {
                prevCr = false;
                if (lineBuffer.size() < maxLineBytes) {
                    lineBuffer.write(b);
                } else {
                    lineOverflowed = true;
                }
            }
        }
    }

    /** 流结束时冲刷末尾可能未带换行符的残留行。 */
    public void finish() {
        prevCr = false;
        if (lineBuffer.size() > 0 || lineOverflowed) {
            flushCurrentLine();
        }
    }

    private void flushCurrentLine() {
        if (lineOverflowed) {
            overflowedLineCount++;
        } else if (lineBuffer.size() > 0) {
            String line = lineBuffer.toString(StandardCharsets.UTF_8);
            if (line.startsWith("data:")) {
                String rawPayload = line.substring(5);
                String payload = rawPayload.startsWith(" ") ? rawPayload.substring(1) : rawPayload;
                if (!payload.isEmpty() && !"[DONE]".equals(payload.trim())) {
                    lastDataPayload = payload;
                    dataLineCount++;
                    if (dataLineConsumer != null) {
                        dataLineConsumer.accept(payload);
                    }
                }
            }
        }
        lineBuffer.reset();
        lineOverflowed = false;
    }

    /** 首个非空分块到达时的纳秒时间戳（未收到分块时为 {@code null}）。 */
    public Long firstChunkNano() {
        return firstChunkNano;
    }

    /** 最近一条非 {@code [DONE]} 的 {@code data:} 载荷。 */
    public String lastDataPayload() {
        return lastDataPayload;
    }

    /** 累计解析到的有效 {@code data:} 行数（不含 {@code [DONE]} 与空行）。 */
    public long dataLineCount() {
        return dataLineCount;
    }

    /** 因超出 {@code maxLineBytes} 上限而被安全丢弃的行数。 */
    public long overflowedLineCount() {
        return overflowedLineCount;
    }
}
