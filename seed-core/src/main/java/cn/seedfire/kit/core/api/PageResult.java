package cn.seedfire.kit.core.api;

import java.util.List;
import java.util.Objects;

/**
 * 统一分页响应载荷（纯 JDK 不可变记录，零第三方依赖）。
 *
 * <p>JSON 序列化严格固定输出 4 个字段：{@code records}、{@code total}、{@code page}、{@code size}。
 * 辅助计算方法 {@link #totalPages()} 与 {@link #hasNext()} 均不采用 JavaBean getter 命名，避免污染 JSON 契约。
 *
 * <p>作为响应出参，{@code size} 仅对小于 1 的非法值保底归一为 {@link PageQuery#DEFAULT_SIZE}，
 * 不强制截断上限，避免内部大页返回时出现 {@code records.size() > size} 导致总页数自相矛盾。
 *
 * @param records 当前页记录列表（{@code null} 自动归一为空不可变列表，不允许包含 {@code null} 元素）
 * @param total   总记录数（负数自动归一为 0）
 * @param page    当前页码（1-based，小于 1 自动归一为 {@link PageQuery#DEFAULT_PAGE}）
 * @param size    每页条数（小于 1 自动归一为 {@link PageQuery#DEFAULT_SIZE}）
 * @param <T>     记录元素类型
 */
public record PageResult<T>(
        List<T> records,
        long total,
        int page,
        int size
) {

    public PageResult {
        records = (records == null) ? List.of() : List.copyOf(records);
        if (total < 0L) {
            total = 0L;
        }
        if (page < 1) {
            page = PageQuery.DEFAULT_PAGE;
        }
        if (size < 1) {
            size = PageQuery.DEFAULT_SIZE;
        }
    }

    /** 构造分页结果。 */
    public static <T> PageResult<T> of(List<T> records, long total, int page, int size) {
        return new PageResult<>(records, total, page, size);
    }

    /** 基于 {@link PageQuery} 构造分页结果。 */
    public static <T> PageResult<T> of(List<T> records, long total, PageQuery query) {
        Objects.requireNonNull(query, "query must not be null");
        return new PageResult<>(records, total, query.page(), query.size());
    }

    /** 构造空分页结果。 */
    public static <T> PageResult<T> empty(int page, int size) {
        return new PageResult<>(List.of(), 0L, page, size);
    }

    /** 基于 {@link PageQuery} 构造空分页结果。 */
    public static <T> PageResult<T> empty(PageQuery query) {
        Objects.requireNonNull(query, "query must not be null");
        return new PageResult<>(List.of(), 0L, query.page(), query.size());
    }

    /** 计算总页数（采用 {@code (total - 1) / size + 1} 防止大数值加法溢出）。 */
    public long totalPages() {
        if (this.total == 0L) {
            return 0L;
        }
        return (this.total - 1L) / this.size + 1L;
    }

    /** 判断是否还存在下一页。 */
    public boolean hasNext() {
        return this.page < totalPages();
    }
}
