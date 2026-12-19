package cn.seedfire.kit.core.trace;

import cn.seedfire.kit.core.id.Ulid;

/**
 * 全链路追踪 ID（TraceId）常量与防注入校验工具。
 *
 * <p>默认复用 {@link Ulid#next()} 生成 26 位时间有序 ULID，同时兼容外部系统传入的合法自定义 TraceId
 * （如 32 位十六进制 W3C TraceId 或短横线/下划线分隔标识），并拒绝含换行符、空格或控制字符的非法输入以防日志注入。
 */
public final class TraceIds {

    /** 全生态统一的链路追踪 HTTP 请求/响应头名称。 */
    public static final String HEADER_TRACE_ID = "X-Trace-Id";

    /** 日志 MDC 中 TraceId 的标准键名。 */
    public static final String MDC_TRACE_ID = "traceId";

    /** 日志 MDC 中 SpanId 的标准键名（预留扩展）。 */
    public static final String MDC_SPAN_ID = "spanId";

    /** 允许的外部 TraceId 最大长度。 */
    public static final int MAX_LENGTH = 64;

    private TraceIds() {
    }

    /** 生成一个新的 26 位时间有序 ULID 作为 TraceId。 */
    public static String next() {
        return Ulid.next();
    }

    /**
     * 校验字符串是否为合法、无日志注入风险的 TraceId。
     *
     * <p>要求长度在 {@code [1, 64]} 之间，且仅包含 ASCII 字母、数字、连字符（{@code -}）或下划线（{@code _}）。
     */
    public static boolean isValid(String candidate) {
        if (candidate == null || candidate.isEmpty() || candidate.length() > MAX_LENGTH) {
            return false;
        }
        for (int i = 0; i < candidate.length(); i++) {
            char c = candidate.charAt(i);
            boolean allowed = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || c == '-'
                    || c == '_';
            if (!allowed) {
                return false;
            }
        }
        return true;
    }

    /**
     * 清洗外部传入的 TraceId：去除首尾空白后若合法则原样返回，否则返回 {@code null}。
     */
    public static String sanitizeOrNull(String candidate) {
        if (candidate == null) {
            return null;
        }
        String trimmed = candidate.trim();
        return isValid(trimmed) ? trimmed : null;
    }

    /**
     * 清洗外部传入的 TraceId：去除首尾空白后若合法则沿用，否则生成一个新的 ULID。
     */
    public static String sanitizeOrGenerate(String candidate) {
        String valid = sanitizeOrNull(candidate);
        return valid != null ? valid : next();
    }
}
