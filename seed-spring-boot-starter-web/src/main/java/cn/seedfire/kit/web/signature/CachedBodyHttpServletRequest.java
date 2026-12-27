package cn.seedfire.kit.web.signature;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;

/**
 * 有界请求体缓存包装器，支持在 Filter 验签与下游 Spring MVC {@code @RequestBody} 反序列化之间多次读取原始字节。
 *
 * <p><b>防 OOM 契约</b>：
 * <ul>
 *   <li>读流前优先检查 {@code request.getContentLengthLong() > maxBodyBytes} 快速拒绝（零缓冲分配）；</li>
 *   <li>流式读取严格按 {@code maxBodyBytes} 设限，超限立即中断并抛出 {@link PayloadTooLargeException}，抵御伪造 {@code Content-Length} 或 {@code chunked} 攻击；</li>
 *   <li>适用于 JSON / 二进制 Body 的开放 API；若在构造本包装器之前已调用 {@code getParameter*} 解析表单请求，原始输入流可能已被容器耗尽。</li>
 * </ul>
 */
public class CachedBodyHttpServletRequest extends HttpServletRequestWrapper {

    /** 默认最大可缓存请求体字节数（10 MB）。 */
    public static final int DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024;

    private static final int READ_BUFFER_SIZE = 4096;          // 流式读取块大小
    private static final int MAX_INITIAL_CAPACITY = 65_536;    // ByteArrayOutputStream 预分配容量上限

    private final byte[] cachedBody;    // 已缓存的原始请求体字节数组

    /** 使用默认上限（{@value #DEFAULT_MAX_BODY_BYTES} 字节）读取并缓存请求体。 */
    public CachedBodyHttpServletRequest(HttpServletRequest request) throws IOException {
        this(request, DEFAULT_MAX_BODY_BYTES);
    }

    /**
     * 按指定字节上限读取并缓存原始请求体。
     *
     * @param request      原始 Servlet 请求
     * @param maxBodyBytes 最大允许字节数（须 {@code >= 0}）
     * @throws PayloadTooLargeException 请求体声明长度或实际读取字节数超过 {@code maxBodyBytes} 时抛出
     */
    public CachedBodyHttpServletRequest(HttpServletRequest request, int maxBodyBytes) throws IOException {
        super(request);
        if (maxBodyBytes < 0) {
            throw new IllegalArgumentException("maxBodyBytes must not be negative: " + maxBodyBytes);
        }
        long declaredLength = request.getContentLengthLong();
        if (declaredLength > maxBodyBytes) {
            throw new PayloadTooLargeException(maxBodyBytes);
        }
        this.cachedBody = readBounded(request.getInputStream(), maxBodyBytes, declaredLength);
    }

    /** 返回已缓存请求体的防御性拷贝。 */
    public byte[] getCachedBody() {
        return this.cachedBody.clone();
    }

    /** 同包内部零拷贝只读访问（供验签计算 SHA-256 使用，禁止修改返回数组内容）。 */
    byte[] rawCachedBody() {
        return this.cachedBody;
    }

    @Override
    public ServletInputStream getInputStream() {
        return new CachedBodyServletInputStream(this.cachedBody);
    }

    @Override
    public BufferedReader getReader() throws IOException {
        var encoding = getCharacterEncoding();
        if (encoding == null || encoding.isBlank()) {
            return new BufferedReader(new InputStreamReader(getInputStream(), StandardCharsets.UTF_8));
        }
        return new BufferedReader(new InputStreamReader(getInputStream(), encoding));
    }

    private static byte[] readBounded(InputStream inputStream, int maxBodyBytes, long declaredLength) throws IOException {
        if (inputStream == null) {
            return new byte[0];
        }
        int initialCapacity = (declaredLength > 0 && declaredLength <= MAX_INITIAL_CAPACITY) ? (int) declaredLength : 256;
        var bufferStream = new ByteArrayOutputStream(initialCapacity);
        byte[] chunkBuffer = new byte[READ_BUFFER_SIZE];
        long totalRead = 0L;
        int bytesRead;
        while ((bytesRead = inputStream.read(chunkBuffer)) != -1) {
            totalRead += bytesRead;
            if (totalRead > maxBodyBytes) {
                throw new PayloadTooLargeException(maxBodyBytes);
            }
            bufferStream.write(chunkBuffer, 0, bytesRead);
        }
        return bufferStream.toByteArray();
    }

    /** 请求体超过允许缓存上限时抛出的运行时异常。 */
    public static final class PayloadTooLargeException extends RuntimeException {

        private static final long serialVersionUID = 1L;

        private final int maxBodyBytes;    // 触发拒绝的最大允许字节数

        public PayloadTooLargeException(int maxBodyBytes) {
            super("Request payload exceeds maximum allowed size of " + maxBodyBytes + " bytes");
            this.maxBodyBytes = maxBodyBytes;
        }

        /** 返回触发拒绝的最大允许字节数。 */
        public int maxBodyBytes() {
            return this.maxBodyBytes;
        }
    }

    private static final class CachedBodyServletInputStream extends ServletInputStream {

        private final ByteArrayInputStream delegate;    // 内存字节流委托

        private CachedBodyServletInputStream(byte[] cachedBody) {
            this.delegate = new ByteArrayInputStream(cachedBody);
        }

        @Override
        public boolean isFinished() {
            return this.delegate.available() == 0;
        }

        @Override
        public boolean isReady() {
            return true;
        }

        @Override
        public void setReadListener(ReadListener readListener) {
            throw new UnsupportedOperationException("Async ReadListener is not supported on CachedBodyHttpServletRequest");
        }

        @Override
        public int available() {
            return this.delegate.available();
        }

        @Override
        public int read() {
            return this.delegate.read();
        }

        @Override
        public int read(byte[] b, int off, int len) {
            return this.delegate.read(b, off, len);
        }
    }
}
