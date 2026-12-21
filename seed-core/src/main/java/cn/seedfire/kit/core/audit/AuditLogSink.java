package cn.seedfire.kit.core.audit;

import java.util.List;

/**
 * 旁路审计事件批量下沉 SPI 契约（纯 JDK 函数式接口，零外部依赖）。
 *
 * <p>业务系统可将其对接至 PostgreSQL 批量写入（如 {@code JdbcClient} / {@code JdbcTemplate.batchUpdate}）
 * 或未来的外部审计存储；仅当 Spring 容器中注册了本接口实现 Bean 时，日志 Starter 才会按需激活后台异步审计调度器。
 *
 * <p><b>可靠性约定</b>：异步审计调度器提供 {@code at-most-once} 语义；当 {@link #writeBatch(List)} 抛出异常时，
 * 调度器不会重试，而是将整批记为降级丢弃并输出带 {@code auditFallback=true} 的 {@code ERROR} 日志，
 * 同时保持后台线程存活以继续处理后续批次。强一致涉钱流水严禁通过本 SPI 落库。
 */
@FunctionalInterface
public interface AuditLogSink {

    /**
     * 批量下沉审计事件。
     *
     * @param events 非空不可变事件批次（已按配置完成 {@code traceId}/{@code service} 补齐与敏感字段脱敏）
     * @throws Exception 写入失败时可抛出异常交由调度器执行降级日志与指标统计
     */
    void writeBatch(List<AuditEvent> events) throws Exception;
}
