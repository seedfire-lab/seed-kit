package cn.seedfire.kit.core.state;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;

import org.junit.jupiter.api.Test;

import cn.seedfire.kit.core.api.SeedApiException;

class StateTransitionsTest {

    enum PayStatus {
        PENDING, PAID, CLOSED, REFUNDED
    }

    @Test
    void validatesAllowedTransitionsTerminalsAndCustomExceptions() {
        StateTransitions<PayStatus> machine = StateTransitions.builder(PayStatus.class)
                .allow(PayStatus.PENDING, PayStatus.PAID, PayStatus.CLOSED)
                .allowAll(PayStatus.PAID, List.of(PayStatus.REFUNDED))
                .terminal(PayStatus.CLOSED, PayStatus.REFUNDED)
                .build();

        assertThat(machine.canTransition(PayStatus.PENDING, PayStatus.PAID)).isTrue();
        assertThat(machine.canTransition(PayStatus.PENDING, PayStatus.CLOSED)).isTrue();
        assertThat(machine.canTransition(PayStatus.PAID, PayStatus.REFUNDED)).isTrue();
        assertThat(machine.canTransition(PayStatus.CLOSED, PayStatus.PAID)).isFalse();
        assertThat(machine.canTransition(null, PayStatus.PAID)).isFalse();
        assertThat(machine.canTransition(PayStatus.PENDING, null)).isFalse();

        assertThat(machine.isTerminal(PayStatus.CLOSED)).isTrue();
        assertThat(machine.isTerminal(PayStatus.REFUNDED)).isTrue();
        assertThat(machine.isTerminal(PayStatus.PENDING)).isFalse();
        assertThat(machine.isTerminal(null)).isFalse();

        assertThat(machine.allowedTargets(PayStatus.PENDING))
                .containsExactlyInAnyOrder(PayStatus.PAID, PayStatus.CLOSED);
        assertThat(machine.allowedTargets(null)).isEmpty();
        assertThatThrownBy(() -> machine.allowedTargets(PayStatus.PENDING).add(PayStatus.REFUNDED))
                .isInstanceOf(UnsupportedOperationException.class);

        machine.requireTransition(PayStatus.PENDING, PayStatus.PAID);
        assertThatThrownBy(() -> machine.requireTransition(PayStatus.CLOSED, PayStatus.PAID))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("CLOSED -> PAID");

        assertThatThrownBy(() -> machine.requireTransition(
                PayStatus.REFUNDED,
                PayStatus.PAID,
                () -> SeedApiException.conflict("INVALID_PAY_STATE", "Order already refunded", null)))
                .isInstanceOf(SeedApiException.class)
                .extracting(ex -> ((SeedApiException) ex).errorCode())
                .isEqualTo("INVALID_PAY_STATE");

        // Valid transition must NOT invoke exceptionSupplier
        boolean[] invoked = { false };
        machine.requireTransition(PayStatus.PENDING, PayStatus.PAID, () -> {
            invoked[0] = true;
            return new IllegalStateException("should not run");
        });
        assertThat(invoked[0]).isFalse();
    }

    @Test
    void builtInstanceIsIsolatedFromSubsequentBuilderMutationsAndRejectsNullTargets() {
        StateTransitions.Builder<PayStatus> builder = StateTransitions.builder(PayStatus.class)
                .allow(PayStatus.PENDING, PayStatus.PAID);
        StateTransitions<PayStatus> snapshot = builder.build();

        builder.allow(PayStatus.PENDING, PayStatus.CLOSED);
        assertThat(snapshot.canTransition(PayStatus.PENDING, PayStatus.CLOSED)).isFalse();

        assertThatThrownBy(() -> StateTransitions.builder(PayStatus.class)
                .allowAll(PayStatus.PENDING, java.util.Arrays.asList(PayStatus.PAID, null)))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    void rejectsTerminalStateConfiguredWithOutgoingTransitions() {
        StateTransitions.Builder<PayStatus> builder = StateTransitions.builder(PayStatus.class)
                .allow(PayStatus.CLOSED, PayStatus.PAID)
                .terminal(PayStatus.CLOSED);

        assertThatThrownBy(builder::build)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("CLOSED");
    }
}
