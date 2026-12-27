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

    private final byte[] network;     // 主机位已归零的网络地址字节（4 字节 IPv4 或 16 字节 IPv6）
    private final int prefixBits;     // 前缀掩码位数（IPv4: 0..32，IPv6: 0..128）
    private final String canonical;   // 规范化 CIDR 文本表示

    private CidrRule(byte[] network, int prefixBits, String canonical) {
        this.network = network;
        this.prefixBits = prefixBits;
        this.canonical = canonical;
    }

    /**
     * 解析单 IP 或 CIDR 网段字符串。
     *
     * @param ipCidr 单 IP 或 CIDR（如 {@code 127.0.0.1}、{@code 192.168.1.0/24}、{@code ::1}）
     * @return 解析后的不可变匹配规则
     * @throws IllegalArgumentException 输入为空或格式非法时抛出
     */
    public static CidrRule parse(String ipCidr) {
        var parsedRule = tryParse(ipCidr);
        if (parsedRule == null) {
            throw new IllegalArgumentException("Invalid IP or CIDR rule: " + ipCidr);
        }
        return parsedRule;
    }

    /** 尝试解析单 IP 或 CIDR 网段字符串，格式非法时返回 {@code null}。 */
    public static CidrRule tryParse(String ipCidr) {
        if (ipCidr == null || ipCidr.isBlank()) {
            return null;
        }
        var trimmedInput = ipCidr.trim();
        int slashIndex = trimmedInput.indexOf('/');
        var addressPart = slashIndex < 0 ? trimmedInput : trimmedInput.substring(0, slashIndex).trim();

        // 解析基础 IP 字面量（不触发 DNS 查询）
        InetAddress networkAddress = IpAddresses.parse(addressPart);
        if (networkAddress == null) {
            return null;
        }
        byte[] networkBytes = networkAddress.getAddress();
        int maxBits = networkBytes.length * 8;

        // 解析并校验前缀位数
        int parsedPrefixBits = slashIndex < 0
                ? maxBits
                : parsePrefixBits(trimmedInput.substring(slashIndex + 1).trim(), maxBits);
        if (parsedPrefixBits < 0) {
            return null;
        }

        // 清零主机位并生成规范化表示
        zeroHostBits(networkBytes, parsedPrefixBits);
        try {
            var canonicalHost = InetAddress.getByAddress(networkBytes).getHostAddress();
            return new CidrRule(networkBytes, parsedPrefixBits, canonicalHost + "/" + parsedPrefixBits);
        } catch (UnknownHostException ex) {
            return null;
        }
    }

    /** 判断字节形式 IP 地址（4 字节 IPv4 或 16 字节 IPv6）是否命中本规则。 */
    public boolean matches(byte[] address) {
        if (address == null || address.length != this.network.length) {
            return false;
        }
        int fullBytes = this.prefixBits / 8;
        int remainingBits = this.prefixBits % 8;
        for (int i = 0; i < fullBytes; i++) {
            if (address[i] != this.network[i]) {
                return false;
            }
        }
        if (remainingBits > 0) {
            int mask = (0xFF << (8 - remainingBits)) & 0xFF;
            return (address[fullBytes] & mask) == (this.network[fullBytes] & mask);
        }
        return true;
    }

    /** 判断 {@link InetAddress} 是否命中本规则。 */
    public boolean matches(InetAddress address) {
        return address != null && matches(address.getAddress());
    }

    /** 判断字符串 IP 字面量是否命中本规则（非法 IP 返回 {@code false}；热路径建议复用已解析的 {@code byte[]}）。 */
    public boolean matches(String ipLiteral) {
        InetAddress parsedAddress = IpAddresses.parse(ipLiteral);
        return parsedAddress != null && matches(parsedAddress.getAddress());
    }

    /** 返回前缀掩码位数（IPv4 为 {@code 0..32}，IPv6 为 {@code 0..128}）。 */
    public int prefixBits() {
        return this.prefixBits;
    }

    /** 返回主机位归零后的规范化 CIDR 字符串表示。 */
    public String canonical() {
        return this.canonical;
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof CidrRule that)) {
            return false;
        }
        return this.prefixBits == that.prefixBits && Arrays.equals(this.network, that.network);
    }

    @Override
    public int hashCode() {
        int result = Arrays.hashCode(this.network);
        result = 31 * result + this.prefixBits;
        return result;
    }

    @Override
    public String toString() {
        return this.canonical;
    }

    private static int parsePrefixBits(String prefixPart, int maxBits) {
        if (prefixPart.isEmpty()) {
            return -1;
        }
        try {
            int prefix = Integer.parseInt(prefixPart);
            return (prefix < 0 || prefix > maxBits) ? -1 : prefix;
        } catch (NumberFormatException ex) {
            return -1;
        }
    }

    /** 清零前缀之外的主机位，保证等价网段的 canonical / equals / hashCode 严格一致。 */
    private static void zeroHostBits(byte[] networkBytes, int prefixBits) {
        int fullBytes = prefixBits / 8;
        int remainingBits = prefixBits % 8;
        int zeroStartIndex = fullBytes;
        if (remainingBits > 0) {
            int mask = (0xFF << (8 - remainingBits)) & 0xFF;
            networkBytes[fullBytes] = (byte) (networkBytes[fullBytes] & mask);
            zeroStartIndex = fullBytes + 1;
        }
        for (int i = zeroStartIndex; i < networkBytes.length; i++) {
            networkBytes[i] = 0;
        }
    }
}
