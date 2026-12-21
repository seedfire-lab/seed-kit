package cn.seedfire.kit.core.api;

/**
 * 统一分页查询参数（纯 JDK 不可变记录，零第三方依赖）。
 *
 * <p>边界归一化逻辑直接内置于紧凑构造函数中，确保无论是代码显式构造还是 Spring MVC
 * 请求参数直接绑定（走 canonical constructor），非法页码或超大 {@code size} 都会被安全归一到
 * {@code [1, MAX_SIZE]} 范围内，防止恶意分页请求拖垮数据库。
 *
 * @param page 页码（从 1 开始，小于 1 自动归一为 {@link #DEFAULT_PAGE}）
 * @param size 每页条数（小于 1 自动归一为 {@link #DEFAULT_SIZE}，超过 {@link #MAX_SIZE} 截断为 {@link #MAX_SIZE}）
 */
public record PageQuery(int page, int size) {

    /** 默认页码（1-based）。 */
    public static final int DEFAULT_PAGE = 1;

    /** 默认每页条数。 */
    public static final int DEFAULT_SIZE = 20;

    /** 全生态分页查询硬上限（大批量导出请使用流式查询而非分页接口）。 */
    public static final int MAX_SIZE = 200;

    public PageQuery {
        if (page < 1) {
            page = DEFAULT_PAGE;
        }
        if (size < 1) {
            size = DEFAULT_SIZE;
        } else if (size > MAX_SIZE) {
            size = MAX_SIZE;
        }
    }

    /** 返回默认分页查询（第 1 页，每页 20 条）。 */
    public static PageQuery defaults() {
        return new PageQuery(DEFAULT_PAGE, DEFAULT_SIZE);
    }

    /** 允许空值入参的便捷工厂方法，空值回退默认页码/条数并执行边界归一化。 */
    public static PageQuery of(Integer page, Integer size) {
        int resolvedPage = (page == null) ? DEFAULT_PAGE : page;
        int resolvedSize = (size == null) ? DEFAULT_SIZE : size;
        return new PageQuery(resolvedPage, resolvedSize);
    }

    /** 计算 SQL {@code OFFSET} 偏移量（使用 {@code long} 防止大页码乘积溢出）。 */
    public long offset() {
        return (long) (this.page - 1) * this.size;
    }
}
