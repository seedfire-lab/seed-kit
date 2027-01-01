package cn.seedfire.kit.core.auth;

import java.util.Objects;
import java.util.Set;

/**
 * 中立数据范围模型（不绑定具体 ORM/SQL 拦截实现，与 {@code SeedAdmin} {@code NeutralDataScope} 字段语义一致）。
 *
 * @since 0.5.3
 */
public record SeedDataScope(
        ScopeType scopeType,    // 数据范围类型（ALL / DEPT_AND_CHILD / DEPT_ONLY / CUSTOM_DEPTS / SELF）
        Set<Long> deptIds       // 可见部门 ID 不可变集合（无部门过滤时为空集）
) {

    /** 全部数据范围常量。 */
    public static final SeedDataScope ALL = new SeedDataScope(ScopeType.ALL, Set.of());

    /** 仅本人数据范围常量。 */
    public static final SeedDataScope SELF = new SeedDataScope(ScopeType.SELF, Set.of());

    public SeedDataScope {
        Objects.requireNonNull(scopeType, "scopeType must not be null");
        if (deptIds == null || deptIds.isEmpty()) {
            deptIds = Set.of();
        } else {
            deptIds = Set.copyOf(deptIds);
        }
    }

    /** 中立数据范围枚举类型。 */
    public enum ScopeType {
        ALL,               // 全部数据权限
        DEPT_AND_CHILD,    // 本部门及以下数据权限
        DEPT_ONLY,         // 仅本部门数据权限
        CUSTOM_DEPTS,      // 自定义指定部门集合
        SELF               // 仅本人数据权限
    }
}
