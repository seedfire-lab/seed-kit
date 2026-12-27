package cn.seedfire.kit.redis.lock;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

import org.aopalliance.intercept.MethodInvocation;
import org.springframework.expression.EvaluationContext;
import org.springframework.expression.EvaluationException;
import org.springframework.expression.spel.support.SimpleEvaluationContext;

import cn.seedfire.kit.redis.lock.DistributedLockMetadataResolver.LockMetadata;

/**
 * 分布式锁业务键解析器：基于只读 {@link SimpleEvaluationContext} 求值 SpEL，并执行空值拦截与超长可读哈希兜底。
 *
 * <p>当业务锁名长度超过 {@code maxKeyLength} 时，归一化为 {@code <readablePrefix>:sha256:<16位十六进制摘要>}，
 * 其中 {@code readablePrefix} 上限为 {@code min(64, maxKeyLength - 24)}。
 */
final class DistributedLockKeyResolver {

    private static final int READABLE_PREFIX_LENGTH = 64;
    private static final String HASH_SEPARATOR = ":sha256:";
    private static final int HASH_HEX_LENGTH = 16;
    private static final char[] HEX_CHARS = "0123456789abcdef".toCharArray();

    private final int maxKeyLength;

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
        return normalizeLength(rawKey);
    }

    private String evaluateSpel(LockMetadata metadata, MethodInvocation invocation) {
        EvaluationContext context = buildEvaluationContext(metadata, invocation);
        Object evaluated;
        try {
            evaluated = metadata.expression().getValue(context);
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

    private EvaluationContext buildEvaluationContext(LockMetadata metadata, MethodInvocation invocation) {
        SimpleEvaluationContext context = SimpleEvaluationContext.forReadOnlyDataBinding().build();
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

    private String normalizeLength(String lockName) {
        if (lockName.length() <= this.maxKeyLength) {
            return lockName;
        }
        int hashPartLength = HASH_SEPARATOR.length() + HASH_HEX_LENGTH;
        int prefixLimit = Math.min(READABLE_PREFIX_LENGTH, this.maxKeyLength - hashPartLength);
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
