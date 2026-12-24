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
 * 方法入参与返回值安全格式化器。
 *
 * <p>核心护栏：
 * <ul>
 *   <li>自动跳过二进制流、Web 容器对象与响应式流并输出 {@code <omitted:SimpleName>}，零 Servlet/WebFlux 编译依赖；</li>
 *   <li>对 {@link SecretValue}（含嵌套字段）固定输出 {@code [REDACTED]}；</li>
 *   <li>类路径存在 Jackson 3 时通过按需加载的内部静态类构建独立轻量 {@code JsonMapper}，无 Jackson 时无缝降级；</li>
 *   <li>入参采用 {@code paramName=value, ...} 格式并统一经 {@link LogMessageSanitizer#sanitizeAndTruncateUtf8(String, int)} 脱敏截断。</li>
 * </ul>
 *
 * @since 0.5.1
 */
public final class LogPayloadFormatter {

    private static final String REDACTED = "[REDACTED]";

    private static final boolean JACKSON_PRESENT = ClassUtils.isPresent(
            "tools.jackson.databind.json.JsonMapper", LogPayloadFormatter.class.getClassLoader());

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
    private final boolean useJackson;                                 // 是否启用可选 Jackson 3 序列化
    private volatile LogMessageSanitizer cachedSanitizer;             // 首次解析后缓存的脱敏器实例

    /** 使用默认 {@link LogMessageSanitizer#defaults()} 与自动检测的 Jackson 3 能力构造格式化器。 */
    public LogPayloadFormatter() {
        this(LogMessageSanitizer.defaults());
    }

    /** 使用指定 {@link LogMessageSanitizer} 构造格式化器。 */
    public LogPayloadFormatter(LogMessageSanitizer sanitizer) {
        Objects.requireNonNull(sanitizer, "sanitizer must not be null");
        this.sanitizerSupplier = () -> sanitizer;
        this.cachedSanitizer = sanitizer;
        this.useJackson = JACKSON_PRESENT;
    }

    LogPayloadFormatter(Supplier<LogMessageSanitizer> sanitizerSupplier, boolean enableJackson) {
        this.sanitizerSupplier = Objects.requireNonNull(sanitizerSupplier, "sanitizerSupplier must not be null");
        this.useJackson = enableJackson && JACKSON_PRESENT;
    }

    /** 将方法入参数组格式化为单行脱敏且总字节受控的 {@code name=value, ...} 文本。 */
    public String formatArgs(String[] paramNames, Object[] args, boolean[] ignoredParams, int maxBytes) {
        if (args == null || args.length == 0) {
            return "";
        }
        StringBuilder builder = new StringBuilder(Math.min(maxBytes, 256));
        for (int i = 0; i < args.length; i++) {
            if (i > 0) {
                builder.append(", ");
            }
            String paramName = (paramNames != null && i < paramNames.length && paramNames[i] != null)
                    ? paramNames[i]
                    : ("arg" + i);
            builder.append(paramName).append('=');
            if (ignoredParams != null && i < ignoredParams.length && ignoredParams[i]) {
                builder.append("<ignored>");
            } else {
                builder.append(formatSingleValue(args[i]));
            }
        }
        return sanitizeSingleLine(builder.toString(), maxBytes);
    }

    /** 将方法返回值格式化为单行脱敏且字节受控的文本。 */
    public String formatResult(Object result, int maxBytes) {
        return sanitizeSingleLine(formatSingleValue(result), maxBytes);
    }

    /** 判断指定对象类型是否属于应跳过序列化的流/容器类型。 */
    static boolean shouldOmit(Class<?> type) {
        return type != null && OMITTED_CLASS_CACHE.get(type);
    }

    private String formatSingleValue(Object value) {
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
            return quoteString(charSequence.toString());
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
            } catch (Exception | StackOverflowError ignored) {
                return safeToString(value);
            }
        }
        return safeToString(value);
    }

    private String sanitizeSingleLine(String rawText, int maxBytes) {
        String singleLine = escapeLineBreaks(rawText);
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

    private static String safeToString(Object value) {
        try {
            return Objects.toString(value);
        } catch (Exception | StackOverflowError ex) {
            return "<unserializable:" + value.getClass().getSimpleName() + ">";
        }
    }

    private static String quoteString(String text) {
        StringBuilder quoted = new StringBuilder(text.length() + 2);
        quoted.append('"');
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '"' -> quoted.append("\\\"");
                case '\\' -> quoted.append("\\\\");
                case '\r' -> quoted.append("\\r");
                case '\n' -> quoted.append("\\n");
                default -> quoted.append(c);
            }
        }
        quoted.append('"');
        return quoted.toString();
    }

    private static String escapeLineBreaks(String text) {
        if (text.indexOf('\n') < 0 && text.indexOf('\r') < 0) {
            return text;
        }
        StringBuilder escaped = new StringBuilder(text.length() + 8);
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\r') {
                escaped.append("\\r");
            } else if (c == '\n') {
                escaped.append("\\n");
            } else {
                escaped.append(c);
            }
        }
        return escaped.toString();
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
            SimpleModule secretValueModule = new SimpleModule("SeedMethodLogSecretValueModule");
            secretValueModule.addSerializer(SecretValue.class, new ValueSerializer<>() {
                @Override
                public void serialize(SecretValue value, JsonGenerator gen, SerializationContext ctxt)
                        throws JacksonException {
                    gen.writeString(REDACTED);
                }
            });
            return JsonMapper.builder()
                    .disable(SerializationFeature.FAIL_ON_EMPTY_BEANS)
                    .addModule(secretValueModule)
                    .build();
        }

        private static String writeValueAsString(Object value) {
            return MAPPER.writeValueAsString(value);
        }
    }
}
