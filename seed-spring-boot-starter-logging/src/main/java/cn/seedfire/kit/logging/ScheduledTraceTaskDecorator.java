package cn.seedfire.kit.logging;

import org.slf4j.MDC;
import org.springframework.core.task.TaskDecorator;

import cn.seedfire.kit.core.trace.TraceIds;

/**
 * 定时任务（{@code @Scheduled}）链路 ID 注入装饰器。
 *
 * <p>通过 Spring 原生 {@code TaskScheduler} 装饰器机制（兼容平台线程池与 JDK 25 虚拟线程调度器，无需 AspectJ），
 * 在每次定时任务触发入口自动为缺失 {@code traceId} 的执行上下文签发新的 ULID，并在 {@code finally} 中
 * 精准移除或恢复进入前旧值，避免无脑 {@code MDC.clear()} 误伤外部或测试上下文。
 */
public class ScheduledTraceTaskDecorator implements TaskDecorator {

    @Override
    public Runnable decorate(Runnable runnable) {
        return () -> {
            String previous = MDC.get(TraceIds.MDC_TRACE_ID);
            boolean generated = (previous == null || previous.isBlank());
            if (generated) {
                MDC.put(TraceIds.MDC_TRACE_ID, TraceIds.next());
            }
            try {
                runnable.run();
            } finally {
                if (generated) {
                    if (previous == null) {
                        MDC.remove(TraceIds.MDC_TRACE_ID);
                    } else {
                        MDC.put(TraceIds.MDC_TRACE_ID, previous);
                    }
                }
            }
        };
    }
}
