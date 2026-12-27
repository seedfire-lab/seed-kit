package cn.seedfire.kit.redis.lock;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Optional;

import org.aopalliance.intercept.MethodInvocation;
import org.springframework.core.convert.TypeDescriptor;
import org.springframework.expression.EvaluationContext;
import org.springframework.expression.EvaluationException;
import org.springframework.expression.PropertyAccessor;
import org.springframework.expression.TypeConverter;
import org.springframework.expression.TypedValue;
import org.springframework.expression.spel.ExpressionState;
import org.springframework.expression.spel.SpelEvaluationException;
import org.springframework.expression.spel.SpelMessage;
import org.springframework.expression.spel.SpelNode;
import org.springframework.expression.spel.ast.Elvis;
import org.springframework.expression.spel.ast.OpPlus;
import org.springframework.expression.spel.ast.Ternary;
import org.springframework.expression.spel.standard.SpelExpression;
import org.springframework.expression.spel.support.DataBindingPropertyAccessor;
import org.springframework.expression.spel.support.SimpleEvaluationContext;

import cn.seedfire.kit.redis.lock.DistributedLockMetadataResolver.LockMetadata;

/**
 * 分布式锁业务键解析器：基于共享只读 {@link DataBindingPropertyAccessor} 与 {@link SimpleEvaluationContext} 求值 SpEL，
 * 拦截拼接子表达式 {@code null} 值与非法键字符，并对超长键执行 UTF-16 安全的可读哈希截断。
 *
 * <p>当业务锁名长度超过 {@code maxKeyLength} 时，归一化为 {@code <readablePrefix>:sha256:<16位十六进制摘要>}，
 * 其中 {@code readablePrefix} 上限为 {@code min(64, maxKeyLength - 24)}。
 */
final class DistributedLockKeyResolver {

    private static final int READABLE_PREFIX_LENGTH = 64;                                                  // 超长截断可读前缀上限
    private static final String HASH_SEPARATOR = ":sha256:";                                               // 摘要分隔符
    private static final int HASH_HEX_LENGTH = 16;                                                         // SHA-256 前 16 位十六进制字符
    private static final int MAX_CONCAT_LENGTH = 100_000;                                                  // 单次拼接最大字符上限防爆
    private static final char[] HEX_CHARS = "0123456789abcdef".toCharArray();                              // 十六进制编码表
    private static final PropertyAccessor READ_ONLY_ACCESSOR = DataBindingPropertyAccessor.forReadOnlyAccess(); // 共享线程安全只读访问器

    private final int maxKeyLength;    // 业务 lockName 长度上限

    DistributedLockKeyResolver(int maxKeyLength) {
        this.maxKeyLength = maxKeyLength;
    }

    /** 根据注解元数据与当前方法调用上下文解析最终业务锁名（不含全局命名空间前缀）。 */
    String resolve(LockMetadata metadata, MethodInvocation invocation) {
        String rawKey = switch (metadata.keyMode()) {
            case DEFAULT_METHOD, STATIC -> metadata.staticKey();
            case SPEL -> evaluateSpel(metadata, invocation);
        };
        if (rawKey == null || rawKey.isBlank()) {
            throw new IllegalArgumentException(
                    "Resolved distributed lock key must not be null or blank on " + metadata.methodDisplay());
        }
        validateKeyCharacters(rawKey, metadata.methodDisplay());
        return normalizeLength(rawKey);
    }

    private String evaluateSpel(LockMetadata metadata, MethodInvocation invocation) {
        EvaluationContext context = buildEvaluationContext(metadata, invocation);
        Object evaluated;
        try {
            if (metadata.expression() instanceof SpelExpression spelExpression) {
                ExpressionState state = new ExpressionState(context);
                evaluated = evaluateNodeRejectingNullConcat(spelExpression.getAST(), state, metadata.methodDisplay());
            } else {
                evaluated = metadata.expression().getValue(context);
            }
        } catch (EvaluationException ex) {
            throw new IllegalArgumentException(
                    "Failed to evaluate @Locked.key SpEL on " + metadata.methodDisplay() + ": " + ex.getMessage(), ex);
        }
        if (evaluated == null) {
            throw new IllegalArgumentException(
                    "Resolved distributed lock key must not be null on " + metadata.methodDisplay());
        }
        return evaluated.toString();
    }

    private static Object evaluateNodeRejectingNullConcat(
            SpelNode node,
            ExpressionState state,
            String methodDisplay) {
        if (node instanceof OpPlus && node.getChildCount() == 2) {
            SpelNode leftNode = node.getChild(0);
            SpelNode rightNode = node.getChild(1);
            Object leftVal = evaluateNodeRejectingNullConcat(leftNode, state, methodDisplay);
            if (leftVal == null) {
                throw new IllegalArgumentException(
                        "Resolved null segment '" + leftNode.toStringAST() + "' in @Locked.key on " + methodDisplay);
            }
            Object rightVal = evaluateNodeRejectingNullConcat(rightNode, state, methodDisplay);
            if (rightVal == null) {
                throw new IllegalArgumentException(
                        "Resolved null segment '" + rightNode.toStringAST() + "' in @Locked.key on " + methodDisplay);
            }
            if (leftVal instanceof String leftStr && rightVal instanceof String rightStr) {
                return concatChecked(leftStr, rightStr, node.getStartPosition());
            }
            if (leftVal instanceof String leftStr) {
                return concatChecked(leftStr, convertOperandToString(rightVal, state), node.getStartPosition());
            }
            if (rightVal instanceof String rightStr) {
                return concatChecked(convertOperandToString(leftVal, state), rightStr, node.getStartPosition());
            }
            if (isIntegralNumber(leftVal) && isIntegralNumber(rightVal)) {
                if (leftVal instanceof Long || rightVal instanceof Long) {
                    return ((Number) leftVal).longValue() + ((Number) rightVal).longValue();
                }
                return ((Number) leftVal).intValue() + ((Number) rightVal).intValue();
            }
            return node.getValue(state);
        }

        if (node instanceof Ternary && node.getChildCount() == 3) {
            TypedValue condValue = node.getChild(0).getTypedValue(state);
            Boolean condition = condValue.getValue() == null
                    ? null
                    : (Boolean) state.convertValue(condValue, TypeDescriptor.valueOf(Boolean.class));
            if (condition == null) {
                throw new SpelEvaluationException(
                        node.getChild(0).getStartPosition(), SpelMessage.TYPE_CONVERSION_ERROR, "null", "boolean");
            }
            return evaluateNodeRejectingNullConcat(node.getChild(condition ? 1 : 2), state, methodDisplay);
        }

        if (node instanceof Elvis && node.getChildCount() == 2) {
            Object primary = evaluateNodeRejectingNullConcat(node.getChild(0), state, methodDisplay);
            if (primary instanceof Optional<?> optional) {
                return optional.isPresent()
                        ? optional.get()
                        : evaluateNodeRejectingNullConcat(node.getChild(1), state, methodDisplay);
            }
            if (primary != null && !"".equals(primary)) {
                return primary;
            }
            return evaluateNodeRejectingNullConcat(node.getChild(1), state, methodDisplay);
        }

        return node.getValue(state);
    }

    private static boolean isIntegralNumber(Object value) {
        return value instanceof Integer || value instanceof Long || value instanceof Short || value instanceof Byte;
    }

    private static String convertOperandToString(Object value, ExpressionState state) {
        TypeConverter converter = state.getEvaluationContext().getTypeConverter();
        TypeDescriptor sourceType = TypeDescriptor.forObject(value);
        TypeDescriptor targetType = TypeDescriptor.valueOf(String.class);
        if (converter.canConvert(sourceType, targetType)) {
            return String.valueOf(converter.convertValue(value, sourceType, targetType));
        }
        return String.valueOf(value);
    }

    private static String concatChecked(String left, String right, int position) {
        if (left.length() > MAX_CONCAT_LENGTH
                || right.length() > MAX_CONCAT_LENGTH
                || left.length() + right.length() > MAX_CONCAT_LENGTH) {
            throw new SpelEvaluationException(
                    position, SpelMessage.MAX_CONCATENATED_STRING_LENGTH_EXCEEDED, MAX_CONCAT_LENGTH);
        }
        return left + right;
    }

    private EvaluationContext buildEvaluationContext(LockMetadata metadata, MethodInvocation invocation) {
        SimpleEvaluationContext context = SimpleEvaluationContext
                .forPropertyAccessors(READ_ONLY_ACCESSOR)
                .withAssignmentDisabled()
                .build();
        Object[] args = invocation.getArguments();
        if (args == null || args.length == 0) {
            return context;
        }

        // 始终绑定位置参数 #p0 / #a0，确保未开启 -parameters 编译选项时仍可用
        for (int i = 0; i < args.length; i++) {
            context.setVariable("p" + i, args[i]);
            context.setVariable("a" + i, args[i]);
        }

        String[] paramNames = metadata.parameterNames();
        if (paramNames != null) {
            int limit = Math.min(paramNames.length, args.length);
            for (int i = 0; i < limit; i++) {
                if (paramNames[i] != null && !paramNames[i].isBlank()) {
                    context.setVariable(paramNames[i], args[i]);
                }
            }
        }
        return context;
    }

    private static void validateKeyCharacters(String rawKey, String methodDisplay) {
        for (int i = 0; i < rawKey.length(); i++) {
            char c = rawKey.charAt(i);
            if (Character.isISOControl(c) || Character.isSpaceChar(c) || Character.isWhitespace(c)
                    || c == '*' || c == '?' || c == '[' || c == ']') {
                throw new IllegalArgumentException(
                        "Resolved distributed lock key contains illegal character (whitespace, control char, or Redis glob wildcard) on "
                                + methodDisplay);
            }
        }
    }

    private String normalizeLength(String lockName) {
        if (lockName.length() <= this.maxKeyLength) {
            return lockName;
        }
        int hashPartLength = HASH_SEPARATOR.length() + HASH_HEX_LENGTH;
        int prefixLimit = Math.min(READABLE_PREFIX_LENGTH, this.maxKeyLength - hashPartLength);
        if (prefixLimit > 0 && Character.isHighSurrogate(lockName.charAt(prefixLimit - 1))) {
            prefixLimit--;
        }
        String prefix = lockName.substring(0, prefixLimit);
        while (prefix.endsWith(":")) {
            prefix = prefix.substring(0, prefix.length() - 1);
        }
        String hash = sha256Hex16(lockName);
        if (prefix.isEmpty()) {
            return "sha256:" + hash;
        }
        return prefix + HASH_SEPARATOR + hash;
    }

    private static String sha256Hex16(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] bytes = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            char[] hex = new char[HASH_HEX_LENGTH];
            for (int i = 0; i < HASH_HEX_LENGTH / 2; i++) {
                int v = bytes[i] & 0xFF;
                hex[i * 2] = HEX_CHARS[v >>> 4];
                hex[i * 2 + 1] = HEX_CHARS[v & 0x0F];
            }
            return new String(hex);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm not available", ex);
        }
    }
}
