package cn.seedfire.kit.core.state;

import java.util.Collection;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/**
 * 轻量级不可变枚举状态机合法迁移校验器（纯 JDK、线程安全、零外部依赖）。
 *
 * <p>适用于支付单、退款单、账单审核与运维审批工单等强状态机业务，集中声明合法状态边并在领域层统一守卫。
 *
 * @param <E> 状态枚举类型
 */
public final class StateTransitions<E extends Enum<E>> {

    private final Class<E> enumType;
    private final EnumMap<E, Set<E>> transitions;

    private StateTransitions(Class<E> enumType, EnumMap<E, Set<E>> transitions) {
        this.enumType = enumType;
        this.transitions = transitions;
    }

    /** 创建指定枚举类型的状态机迁移表构建器。 */
    public static <E extends Enum<E>> Builder<E> builder(Class<E> enumType) {
        return new Builder<>(enumType);
    }

    /** 判断从 {@code from} 迁移到 {@code to} 是否合法（任一参数为 {@code null} 返回 {@code false}）。 */
    public boolean canTransition(E from, E to) {
        if (from == null || to == null) {
            return false;
        }
        Set<E> allowed = this.transitions.get(from);
        return allowed != null && allowed.contains(to);
    }

    /**
     * 断言从 {@code from} 迁移到 {@code to} 合法，非法时抛出 {@link IllegalStateException}。
     */
    public void requireTransition(E from, E to) {
        if (!canTransition(from, to)) {
            throw new IllegalStateException(
                    "Illegal " + this.enumType.getSimpleName() + " transition: " + from + " -> " + to);
        }
    }

    /**
     * 断言从 {@code from} 迁移到 {@code to} 合法，非法时抛出由调用方提供的异常（如 {@code SeedApiException.conflict(...)}）。
     */
    public <X extends Throwable> void requireTransition(E from, E to, Supplier<X> exceptionSupplier) throws X {
        Objects.requireNonNull(exceptionSupplier, "exceptionSupplier must not be null");
        if (!canTransition(from, to)) {
            X ex = exceptionSupplier.get();
            throw Objects.requireNonNull(ex, "exceptionSupplier returned null");
        }
    }

    /** 返回指定状态允许迁移的目标状态不可变集合（{@code from} 为 {@code null} 时返回空集合）。 */
    public Set<E> allowedTargets(E from) {
        if (from == null) {
            return Collections.emptySet();
        }
        Set<E> allowed = this.transitions.get(from);
        return allowed == null ? Collections.emptySet() : allowed;
    }

    /** 判断指定状态是否为终态（无任何合法出边；{@code null} 返回 {@code false}）。 */
    public boolean isTerminal(E state) {
        if (state == null) {
            return false;
        }
        return allowedTargets(state).isEmpty();
    }

    /** {@link StateTransitions} 构建器。 */
    public static final class Builder<E extends Enum<E>> {

        private final Class<E> enumType;
        private final EnumMap<E, EnumSet<E>> mutableTransitions;
        private final EnumSet<E> explicitTerminals;

        private Builder(Class<E> enumType) {
            this.enumType = Objects.requireNonNull(enumType, "enumType must not be null");
            this.mutableTransitions = new EnumMap<>(enumType);
            this.explicitTerminals = EnumSet.noneOf(enumType);
        }

        /** 注册从 {@code from} 允许迁移的一个或多个目标状态。 */
        @SafeVarargs
        public final Builder<E> allow(E from, E... targets) {
            Objects.requireNonNull(from, "from state must not be null");
            Objects.requireNonNull(targets, "targets must not be null");
            EnumSet<E> set = this.mutableTransitions.computeIfAbsent(from, k -> EnumSet.noneOf(this.enumType));
            for (E target : targets) {
                Objects.requireNonNull(target, "target state must not be null");
                set.add(target);
            }
            return this;
        }

        /** 注册从 {@code from} 允许迁移的目标状态集合。 */
        public Builder<E> allowAll(E from, Collection<E> targets) {
            Objects.requireNonNull(from, "from state must not be null");
            Objects.requireNonNull(targets, "targets must not be null");
            EnumSet<E> set = this.mutableTransitions.computeIfAbsent(from, k -> EnumSet.noneOf(this.enumType));
            for (E target : targets) {
                Objects.requireNonNull(target, "target state must not be null");
                set.add(target);
            }
            return this;
        }

        /**
         * 显式声明终态；若在 {@link #build()} 时发现终态同时配置了出边将抛出 {@link IllegalStateException} 以防误配。
         */
        @SafeVarargs
        public final Builder<E> terminal(E... states) {
            Objects.requireNonNull(states, "states must not be null");
            for (E state : states) {
                Objects.requireNonNull(state, "terminal state must not be null");
                this.explicitTerminals.add(state);
            }
            return this;
        }

        /** 构建不可变的 {@link StateTransitions} 实例。 */
        public StateTransitions<E> build() {
            for (E terminal : this.explicitTerminals) {
                EnumSet<E> targets = this.mutableTransitions.get(terminal);
                if (targets != null && !targets.isEmpty()) {
                    throw new IllegalStateException(
                            "Terminal state " + terminal + " must not have outgoing transitions: " + targets);
                }
            }
            EnumMap<E, Set<E>> frozen = new EnumMap<>(this.enumType);
            for (E constant : this.enumType.getEnumConstants()) {
                EnumSet<E> targets = this.mutableTransitions.get(constant);
                if (targets == null || targets.isEmpty()) {
                    frozen.put(constant, Collections.emptySet());
                } else {
                    frozen.put(constant, Collections.unmodifiableSet(EnumSet.copyOf(targets)));
                }
            }
            return new StateTransitions<>(this.enumType, frozen);
        }
    }
}
