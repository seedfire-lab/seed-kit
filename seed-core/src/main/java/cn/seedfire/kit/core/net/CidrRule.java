package cn.seedfire.kit.core.net;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;

/**
 * 不可变 CIDR / 单 IP 匹配规则，基于按位前缀比较，IPv4 与 IPv6 通用。
 *
 * <p>支持单个 IP（自动按 {@code /32} 或 {@code /128} 解析）以及标准 CIDR 网段（如 {@code 10.0.0.0/8}、{@code 2001:db8::/32}），
 * 解析过程复用 {@link IpAddresses}，绝不触发 DNS 查询；同时会自动将前缀位之外的主机位清零，
 * 确保等价网段（如 {@code 192.168.1.10/24} 与 {@code 192.168.1.0/24}）具有一致的 {@link #canonical()}、{@link #equals(Object)} 与 {@link #hashCode()}。
 */
public final class CidrRule {

    private final byte[] network;

    private final int prefixBits;

    private final String canonical;

    private CidrRule(byte[] network, int prefixBits, String canonical) {
        this.network = network;
        this.prefixBits = prefixBits;
        this.canonical = canonical;
    }

    /**
     * 解析单 IP 或 CIDR 网段字符串。
     *
     * @param ipCidr 单 IP 或 CIDR（如 {@code 127.0.0.1}、{@code 192.168.1.0/24}、{@code ::1}）
     * @throws IllegalArgumentException 输入为空或格式非法时抛出
     */
    public static CidrRule parse(String ipCidr) {
        CidrRule rule = tryParse(ipCidr);
        if (rule == null) {
            throw new IllegalArgumentException("Invalid IP or CIDR rule: " + ipCidr);
        }
        return rule;
    }

    /**
     * 尝试解析单 IP 或 CIDR 网段字符串，格式非法时返回 {@code null}。
     */
    public static CidrRule tryParse(String ipCidr) {
        if (ipCidr == null || ipCidr.isBlank()) {
            return null;
        }
        String trimmed = ipCidr.trim();
        int slash = trimmed.indexOf('/');
        String addressPart = slash < 0 ? trimmed : trimmed.substring(0, slash).trim();
        InetAddress networkAddr = IpAddresses.parse(addressPart);
        if (networkAddr == null) {
            return null;
        }
        byte[] networkBytes = networkAddr.getAddress();
        int maxBits = networkBytes.length * 8;
        int prefix = maxBits;
        if (slash >= 0) {
            String prefixPart = trimmed.substring(slash + 1).trim();
            if (prefixPart.isEmpty()) {
                return null;
            }
            try {
                prefix = Integer.parseInt(prefixPart);
            } catch (NumberFormatException ex) {
                return null;
            }
            if (prefix < 0 || prefix > maxBits) {
                return null;
            }
        }
        // 清零主机位，保证等价网段的 canonical / equals / hashCode 严格一致
        int fullBytes = prefix / 8;
        int remainingBits = prefix % 8;
        if (remainingBits > 0) {
            int mask = (0xFF << (8 - remainingBits)) & 0xFF;
            networkBytes[fullBytes] = (byte) (networkBytes[fullBytes] & mask);
            for (int i = fullBytes + 1; i < networkBytes.length; i++) {
                networkBytes[i] = 0;
            }
        } else {
            for (int i = fullBytes; i < networkBytes.length; i++) {
                networkBytes[i] = 0;
            }
        }
        String canonicalHost;
        try {
            canonicalHost = InetAddress.getByAddress(networkBytes).getHostAddress();
        } catch (UnknownHostException ex) {
            return null;
        }
        return new CidrRule(networkBytes, prefix, canonicalHost + "/" + prefix);
    }

    /** 判断字节形式 IP 地址（4 字节 IPv4 或 16 字节 IPv6）是否命中本规则。 */
    public boolean matches(byte[] address) {
        if (address == null || address.length != network.length) {
            return false;
        }
        int fullBytes = prefixBits / 8;
        int remainingBits = prefixBits % 8;
        for (int i = 0; i < fullBytes; i++) {
            if (address[i] != network[i]) {
                return false;
            }
        }
        if (remainingBits > 0) {
            int mask = (0xFF << (8 - remainingBits)) & 0xFF;
            return (address[fullBytes] & mask) == (network[fullBytes] & mask);
        }
        return true;
    }

    /** 判断 {@link InetAddress} 是否命中本规则。 */
    public boolean matches(InetAddress address) {
        return address != null && matches(address.getAddress());
    }

    /** 判断字符串 IP 字面量是否命中本规则（非法 IP 返回 {@code false}；热路径建议复用已解析的 {@code byte[]}）。 */
    public boolean matches(String ipLiteral) {
        InetAddress addr = IpAddresses.parse(ipLiteral);
        return addr != null && matches(addr.getAddress());
    }

    /** 返回前缀掩码位数（IPv4 为 {@code 0..32}，IPv6 为 {@code 0..128}）。 */
    public int prefixBits() {
        return prefixBits;
    }

    /** 返回主机位归零后的规范化 CIDR 字符串表示。 */
    public String canonical() {
        return canonical;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof CidrRule that)) {
            return false;
        }
        return prefixBits == that.prefixBits && Arrays.equals(network, that.network);
    }

    @Override
    public int hashCode() {
        int result = Arrays.hashCode(network);
        result = 31 * result + prefixBits;
        return result;
    }

    @Override
    public String toString() {
        return canonical;
    }
}
