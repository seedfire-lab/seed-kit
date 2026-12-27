package cn.seedfire.kit.webflux.trace;

import java.util.Objects;

import org.slf4j.MDC;

import io.micrometer.context.ThreadLocalAccessor;

/**
 * Micrometer {@link ThreadLocalAccessor} 实现，用于打通 Reactor {@code Context} 与 SLF4J MDC 的自动双向桥接。
 *
 * <p>仅精准读写指定的单个 MDC 键（如 {@code traceId} / {@code spanId}），恢复或清空时执行 {@link MDC#remove(String)}，
 * 绝不误伤其他业务 MDC 上下文。
 */
public final class MdcTraceThreadLocalAccessor implements ThreadLocalAccessor<String> {

    private final String mdcKey;    // 绑定的单个 SLF4J MDC 键名（如 traceId / spanId）

    public MdcTraceThreadLocalAccessor(String mdcKey) {
        if (mdcKey == null || mdcKey.isBlank()) {
            throw new IllegalArgumentException("mdcKey must not be blank");
        }
        this.mdcKey = mdcKey.strip();
    }

    @Override
    public Object key() {
        return this.mdcKey;
    }

    @Override
    public String getValue() {
        return MDC.get(this.mdcKey);
    }

    @Override
    public void setValue(String value) {
        if (value == null) {
            MDC.remove(this.mdcKey);
        } else {
            MDC.put(this.mdcKey, value);
        }
    }

    /** 必须覆写无参重载：Micrometer Context Propagation 1.x 默认实现会抛 UnsupportedOperationException。 */
    @Override
    public void setValue() {
        MDC.remove(this.mdcKey);
    }

    @Override
    public void restore(String previousValue) {
        if (previousValue == null) {
            MDC.remove(this.mdcKey);
        } else {
            MDC.put(this.mdcKey, previousValue);
        }
    }

    /** 必须覆写无参重载，与 {@link #setValue()} 一致，确保快照恢复时安全移除当前 MDC 键。 */
    @Override
    public void restore() {
        MDC.remove(this.mdcKey);
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof MdcTraceThreadLocalAccessor that)) {
            return false;
        }
        return Objects.equals(this.mdcKey, that.mdcKey);
    }

    @Override
    public int hashCode() {
        return Objects.hash(this.mdcKey);
    }
}
