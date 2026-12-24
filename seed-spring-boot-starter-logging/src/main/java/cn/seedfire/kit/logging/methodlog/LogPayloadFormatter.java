package cn.seedfire.kit.logging.methodlog;

import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.Reader;
import java.io.Writer;
import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.security.Principal;
import java.time.temporal.TemporalAccessor;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Flow;
import java.util.function.Supplier;

import org.springframework.core.io.Resource;
import org.springframework.util.ClassUtils;
import org.springframework.validation.Errors;

import cn.seedfire.kit.core.security.LogMessageSanitizer;
import cn.seedfire.kit.core.security.SecretValue;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonGenerator;
import tools.jackson.databind.SerializationContext;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.ValueSerializer;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.module.SimpleModule;

/**
 * 方法入参与返回值安全格式化器（包私有内部实现）。
 *
 * <p>核心护栏：
 * <ul>
 *   <li>自动跳过二进制流、Web 容器对象与响应式流并输出 {@code <omitted:SimpleName>}，零 Servlet/WebFlux 编译依赖；</li>
 *   <li>对 {@link SecretValue}（含嵌套字段）固定输出 {@code [REDACTED]}，对 DTO 内嵌 {@code byte[]}/{@link ByteBuffer}
 *       注册专用占位序列化器避免 Base64 全量内存分配；</li>
 *   <li>类路径存在 Jackson 3 时通过按需加载的内部静态类构建独立轻量 {@code JsonMapper}，无 Jackson 时无缝降级；</li>
 *   <li>对 C0 控制字符（含 {@code \r}/{@code \n}/{@code \u001B}/{@code \u0000}）与 {@code 0x7F} 做单行转义防日志注入，
 *       超大字符串提前截停，并统一经 {@link LogMessageSanitizer#sanitizeAndTruncateUtf8(String, int)} 脱敏截断。</li>
 * </ul>
 */
final class LogPayloadFormatter {

    private static final String REDACTED = "[REDACTED]";
    private static final String JACKSON_MAPPER_CLASS = "tools.jackson.databind.json.JsonMapper";
    /** 预截断额外预留字节窗口（严格小于 {@link LogMessageSanitizer} 的 512B 窗口，确保闭合引号不会被二次预截断切掉）。 */
    private static final int PRE_TRUNCATE_LOOKAHEAD_BYTES = 384;

    private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();

    private static final Set<String> OMITTED_TYPE_NAMES = Set.of(
            "org.springframework.web.multipart.MultipartFile",
            "jakarta.servlet.ServletRequest",
            "jakarta.servlet.ServletResponse",
            "jakarta.servlet.http.HttpSession",
            "javax.servlet.ServletRequest",
            "javax.servlet.ServletResponse",
            "javax.servlet.http.HttpSession",
            "org.springframework.web.server.ServerWebExchange",
            "org.springframework.http.server.reactive.ServerHttpRequest",
            "org.springframework.http.server.reactive.ServerHttpResponse",
            "org.springframework.web.servlet.mvc.method.annotation.ResponseBodyEmitter",
            "org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody",
            "org.reactivestreams.Publisher");

    private static final ClassValue<Boolean> OMITTED_CLASS_CACHE = new ClassValue<>() {
        @Override
        protected Boolean computeValue(Class<?> type) {
            return isOmittedType(type);
        }
    };

    private final Supplier<LogMessageSanitizer> sanitizerSupplier;    // 延迟获取脱敏器（避免 AOP 装配期提前实例化）
    private volatile boolean useJackson;                              // 是否启用可选 Jackson 3 序列化（遇 LinkageError 自动熔断降级）
    private volatile LogMessageSanitizer cachedSanitizer;             // 首次解析后缓存的脱敏器实例

    LogPayloadFormatter() {
        this(LogMessageSanitizer::defaults, true, ClassUtils.getDefaultClassLoader());
    }

    LogPayloadFormatter(LogMessageSanitizer sanitizer) {
        Objects.requireNonNull(sanitizer, "sanitizer must not be null");
        this.sanitizerSupplier = () -> sanitizer;
        this.cachedSanitizer = sanitizer;
        this.useJackson = isJacksonAvailable(ClassUtils.getDefaultClassLoader());
    }

    LogPayloadFormatter(Supplier<LogMessageSanitizer> sanitizerSupplier, boolean enableJackson) {
        this(sanitizerSupplier, enableJackson, ClassUtils.getDefaultClassLoader());
    }

    LogPayloadFormatter(Supplier<LogMessageSanitizer> sanitizerSupplier, boolean enableJackson, ClassLoader classLoader) {
        this.sanitizerSupplier = Objects.requireNonNull(sanitizerSupplier, "sanitizerSupplier must not be null");
        this.useJackson = enableJackson && isJacksonAvailable(classLoader);
    }

    /** 将方法入参数组格式化为单行脱敏且总字节受控的 {@code name=value, ...} 文本。 */
    String formatArgs(String[] paramNames, Object[] args, boolean[] ignoredParams, int maxBytes) {
        if (args == null || args.length == 0) {
            return "";
        }
        int preLimitBytes = computePreLimitBytes(maxBytes);
        StringBuilder builder = new StringBuilder(Math.min(maxBytes, 256));
        int approximateBytes = 0;
        for (int i = 0; i < args.length; i++) {
            String paramName = (paramNames != null && i < paramNames.length && paramNames[i] != null)
                    ? paramNames[i]
                    : ("arg" + i);
            int headerBytes = (i > 0 ? 2 : 0) + utf8Length(paramName) + 1;
            if (i > 0 && approximateBytes + headerBytes + 4 > preLimitBytes) {
                break;
            }
            if (i > 0) {
                builder.append(", ");
            }
            builder.append(paramName).append('=');
            approximateBytes += headerBytes;
            if (ignoredParams != null && i < ignoredParams.length && ignoredParams[i]) {
                builder.append("<ignored>");
                approximateBytes += 9;
            } else {
                int remainingBudget = Math.max(4, preLimitBytes - approximateBytes);
                String formattedValue = formatSingleValue(args[i], remainingBudget);
                builder.append(formattedValue);
                approximateBytes += utf8Length(formattedValue);
            }
        }
        return sanitizeSingleLine(builder.toString(), maxBytes);
    }

    /** 将方法返回值格式化为单行脱敏且字节受控的文本。 */
    String formatResult(Object result, int maxBytes) {
        return sanitizeSingleLine(formatSingleValue(result, computePreLimitBytes(maxBytes)), maxBytes);
    }

    /** 判断指定对象类型是否属于应跳过序列化的流/容器类型。 */
    static boolean shouldOmit(Class<?> type) {
        return type != null && OMITTED_CLASS_CACHE.get(type);
    }

    /** 返回当前实例是否启用了 Jackson 3 序列化（便于隔离单测验证）。 */
    boolean isJacksonEnabled() {
        return useJackson;
    }

    private String formatSingleValue(Object value, int maxExpandedChars) {
        if (value == null) {
            return "null";
        }
        if (value instanceof SecretValue) {
            return REDACTED;
        }
        Class<?> valueClass = value.getClass();
        if (shouldOmit(valueClass)) {
            return "<omitted:" + valueClass.getSimpleName() + ">";
        }
        if (value instanceof CharSequence charSequence) {
            return quoteString(charSequence, maxExpandedChars);
        }
        if (value instanceof Number
                || value instanceof Boolean
                || value instanceof Character
                || value instanceof Enum<?>
                || value instanceof UUID
                || value instanceof TemporalAccessor) {
            return String.valueOf(value);
        }
        if (useJackson) {
            try {
                return JacksonSerializerHolder.writeValueAsString(value);
            } catch (LinkageError ignored) {
                this.useJackson = false;
                return safeToString(value);
            } catch (Exception | StackOverflowError ignored) {
                return safeToString(value);
            }
        }
        return safeToString(value);
    }

    private String sanitizeSingleLine(String rawText, int maxBytes) {
        String singleLine = escapeControlChars(rawText);
        return resolveSanitizer().sanitizeAndTruncateUtf8(singleLine, maxBytes);
    }

    private LogMessageSanitizer resolveSanitizer() {
        LogMessageSanitizer current = cachedSanitizer;
        if (current != null) {
            return current;
        }
        LogMessageSanitizer resolved = sanitizerSupplier.get();
        if (resolved == null) {
            resolved = LogMessageSanitizer.defaults();
        }
        cachedSanitizer = resolved;
        return resolved;
    }

    private static boolean isJacksonAvailable(ClassLoader classLoader) {
        ClassLoader effective = classLoader != null ? classLoader : ClassUtils.getDefaultClassLoader();
        return ClassUtils.isPresent(JACKSON_MAPPER_CLASS, effective);
    }

    private static int computePreLimitBytes(int maxBytes) {
        return maxBytes <= Integer.MAX_VALUE - PRE_TRUNCATE_LOOKAHEAD_BYTES
                ? maxBytes + PRE_TRUNCATE_LOOKAHEAD_BYTES
                : Integer.MAX_VALUE;
    }

    private static String safeToString(Object value) {
        try {
            return Objects.toString(value);
        } catch (Exception | StackOverflowError | LinkageError ex) {
            return "<unserializable:" + value.getClass().getSimpleName() + ">";
        }
    }

    private static String quoteString(CharSequence text, int maxUtf8Bytes) {
        int limitBytes = Math.max(4, maxUtf8Bytes);
        int textLength = text.length();
        StringBuilder quoted = new StringBuilder(Math.min(textLength, limitBytes) + 2);
        quoted.append('"');
        int usedBytes = 2; // 预先扣除首尾双引号的 2 字节，确保总 UTF-8 字节严格 <= limitBytes
        for (int i = 0; i < textLength; i++) {
            char c = text.charAt(i);
            if (Character.isHighSurrogate(c)
                    && i + 1 < textLength
                    && Character.isLowSurrogate(text.charAt(i + 1))) {
                if (usedBytes + 4 > limitBytes) {
                    break;
                }
                quoted.append(c).append(text.charAt(++i));
                usedBytes += 4;
                continue;
            }
            int charBytes = escapedUtf8Bytes(c, true);
            if (usedBytes + charBytes > limitBytes) {
                break;
            }
            appendEscapedChar(quoted, c, true);
            usedBytes += charBytes;
        }
        // 即使预截断也必须闭合双引号，确保 LogMessageSanitizer 对超长带空格 password="..." 仍完整匹配脱敏
        quoted.append('"');
        return quoted.toString();
    }

    private static int escapedUtf8Bytes(char c, boolean escapeQuoteAndBackslash) {
        if ((escapeQuoteAndBackslash && (c == '"' || c == '\\')) || c == '\r' || c == '\n' || c == '\t') {
            return 2;
        }
        if (isControlChar(c)) {
            return 6; // \\u00XX
        }
        if (c < 0x80) {
            return 1;
        }
        return c < 0x800 ? 2 : 3;
    }

    private static int utf8Length(CharSequence text) {
        int bytes = 0;
        int len = text.length();
        for (int i = 0; i < len; i++) {
            char c = text.charAt(i);
            if (c < 0x80) {
                bytes += 1;
            } else if (c < 0x800) {
                bytes += 2;
            } else if (Character.isHighSurrogate(c)
                    && i + 1 < len
                    && Character.isLowSurrogate(text.charAt(i + 1))) {
                bytes += 4;
                i++;
            } else {
                bytes += 3;
            }
        }
        return bytes;
    }

    private static String escapeControlChars(String text) {
        int len = text.length();
        int firstControl = -1;
        for (int i = 0; i < len; i++) {
            if (isControlChar(text.charAt(i))) {
                firstControl = i;
                break;
            }
        }
        if (firstControl < 0) {
            return text;
        }
        StringBuilder escaped = new StringBuilder(len + 16);
        escaped.append(text, 0, firstControl);
        for (int i = firstControl; i < len; i++) {
            appendEscapedChar(escaped, text.charAt(i), false);
        }
        return escaped.toString();
    }

    private static boolean isControlChar(char c) {
        return c < 0x20 || (c >= 0x7F && c <= 0x9F);
    }

    private static void appendEscapedChar(StringBuilder target, char c, boolean escapeQuoteAndBackslash) {
        if (escapeQuoteAndBackslash && c == '"') {
            target.append("\\\"");
        } else if (escapeQuoteAndBackslash && c == '\\') {
            target.append("\\\\");
        } else if (c == '\r') {
            target.append("\\r");
        } else if (c == '\n') {
            target.append("\\n");
        } else if (c == '\t') {
            target.append("\\t");
        } else if (isControlChar(c)) {
            target.append("\\u00")
                    .append(HEX_DIGITS[(c >>> 4) & 0x0F])
                    .append(HEX_DIGITS[c & 0x0F]);
        } else {
            target.append(c);
        }
    }

    private static boolean isOmittedType(Class<?> type) {
        if (type == byte[].class
                || InputStream.class.isAssignableFrom(type)
                || OutputStream.class.isAssignableFrom(type)
                || Reader.class.isAssignableFrom(type)
                || Writer.class.isAssignableFrom(type)
                || ByteBuffer.class.isAssignableFrom(type)
                || File.class.isAssignableFrom(type)
                || Path.class.isAssignableFrom(type)
                || Principal.class.isAssignableFrom(type)
                || Flow.Publisher.class.isAssignableFrom(type)
                || Resource.class.isAssignableFrom(type)
                || Errors.class.isAssignableFrom(type)) {
            return true;
        }
        return matchesOmittedHierarchy(type);
    }

    private static boolean matchesOmittedHierarchy(Class<?> type) {
        for (Class<?> current = type; current != null && current != Object.class; current = current.getSuperclass()) {
            if (OMITTED_TYPE_NAMES.contains(current.getName())) {
                return true;
            }
            for (Class<?> iface : current.getInterfaces()) {
                if (matchesOmittedInterface(iface)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean matchesOmittedInterface(Class<?> iface) {
        if (OMITTED_TYPE_NAMES.contains(iface.getName())) {
            return true;
        }
        for (Class<?> superIface : iface.getInterfaces()) {
            if (matchesOmittedInterface(superIface)) {
                return true;
            }
        }
        return false;
    }

    /** 按需加载的 Jackson 3 独立序列化器隔离类（无 Jackson 类路径时不触发类加载）。 */
    private static final class JacksonSerializerHolder {

        private static final JsonMapper MAPPER = buildMapper();

        private static JsonMapper buildMapper() {
            SimpleModule safeLogModule = new SimpleModule("SeedMethodLogSafeModule");
            safeLogModule.addSerializer(SecretValue.class, new ValueSerializer<>() {
                @Override
                public void serialize(SecretValue value, JsonGenerator gen, SerializationContext ctxt)
                        throws JacksonException {
                    gen.writeString(REDACTED);
                }
            });
            safeLogModule.addSerializer(byte[].class, new ValueSerializer<>() {
                @Override
                public void serialize(byte[] value, JsonGenerator gen, SerializationContext ctxt)
                        throws JacksonException {
                    gen.writeString("<omitted:byte[]>");
                }
            });
            safeLogModule.addSerializer(ByteBuffer.class, new ValueSerializer<>() {
                @Override
                public void serialize(ByteBuffer value, JsonGenerator gen, SerializationContext ctxt)
                        throws JacksonException {
                    gen.writeString("<omitted:ByteBuffer>");
                }
            });
            return JsonMapper.builder()
                    .disable(SerializationFeature.FAIL_ON_EMPTY_BEANS)
                    .addModule(safeLogModule)
                    .build();
        }

        private static String writeValueAsString(Object value) {
            return MAPPER.writeValueAsString(value);
        }
    }
}
