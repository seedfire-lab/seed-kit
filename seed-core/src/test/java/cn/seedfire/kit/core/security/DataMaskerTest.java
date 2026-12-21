package cn.seedfire.kit.core.security;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class DataMaskerTest {

    @Test
    void preservesNullAndBlankAcrossAllMethods() {
        assertThat(DataMasker.maskPhone(null)).isNull();
        assertThat(DataMasker.maskPhone("   ")).isEqualTo("   ");
        assertThat(DataMasker.maskEmail(null)).isNull();
        assertThat(DataMasker.maskEmail(" ")).isEqualTo(" ");
        assertThat(DataMasker.maskAccessKey(null, "ak_sg_")).isNull();
        assertThat(DataMasker.maskPrefix(null, 4)).isNull();
        assertThat(DataMasker.maskIp(null)).isNull();
        assertThat(DataMasker.maskIdCard(null)).isNull();
        assertThat(DataMasker.maskBankCard(null)).isNull();
        assertThat(DataMasker.maskName(null)).isNull();
        assertThat(DataMasker.maskGeneric(null)).isNull();
    }

    @Test
    void masksPhonesWithCountryCodeAndShortNumbers() {
        assertThat(DataMasker.maskPhone("13800138000")).isEqualTo("138****8000");
        assertThat(DataMasker.maskPhone("+8613800138000")).isEqualTo("+86138****8000");
        assertThat(DataMasker.maskPhone("+86 13800138000")).isEqualTo("+86 138****8000");
        assertThat(DataMasker.maskPhone("+86-13800138000")).isEqualTo("+86-138****8000");
        assertThat(DataMasker.maskPhone("12345678")).isEqualTo("12****78");
        assertThat(DataMasker.maskPhone("12345")).isEqualTo("****");
    }

    @Test
    void masksEmailsAndMalformedAddresses() {
        assertThat(DataMasker.maskEmail("alice@seedfire.cn")).isEqualTo("a***@seedfire.cn");
        assertThat(DataMasker.maskEmail("a@b.cn")).isEqualTo("a***@b.cn");
        assertThat(DataMasker.maskEmail("no-at-sign")).isEqualTo("no****gn");
        assertThat(DataMasker.maskEmail("@seedfire.cn")).isEqualTo("@s****cn");
        assertThat(DataMasker.maskEmail("alice@")).isEqualTo("a****");
        assertThat(DataMasker.maskEmail("alias@b@c")).isEqualTo("al****@c");
    }

    @Test
    void masksAccessKeysAndNeverExposesShortSuffixes() {
        // Known prefix with > 4 remaining chars
        assertThat(DataMasker.maskAccessKey("ak_sg_1234567890", "ak_", "ak_sg_"))
                .isEqualTo("ak_sg_****7890");
        // Known prefix with <= 4 remaining chars MUST NOT expose plaintext
        assertThat(DataMasker.maskAccessKey("ak_sg_1234", "ak_sg_"))
                .isEqualTo("ak_sg_****");
        assertThat(DataMasker.maskAccessKey("ak_sg_", "ak_sg_"))
                .isEqualTo("ak_sg_****");
        // Unknown prefix fallback
        assertThat(DataMasker.maskAccessKey("abcd1234wxyz")).isEqualTo("abcd****wxyz");
        assertThat(DataMasker.maskAccessKey("abcdef")).isEqualTo("ab****");
        assertThat(DataMasker.maskAccessKey("abcd")).isEqualTo("****");

        // maskPrefix
        assertThat(DataMasker.maskPrefix("abcdef", 4)).isEqualTo("abcd****");
        assertThat(DataMasker.maskPrefix("abcd", 4)).isEqualTo("****");
        assertThat(DataMasker.maskPrefix("abcdef", 0)).isEqualTo("****");
        assertThat(DataMasker.maskPrefix("abcdef", -2)).isEqualTo("****");
    }

    @Test
    void masksIpv4FullIpv6AndCompressedIpv6() {
        assertThat(DataMasker.maskIp("203.0.113.42")).isEqualTo("203.0.113.***");
        assertThat(DataMasker.maskIp("2001:0db8:85a3:0000:0000:8a2e:0370:7334")).isEqualTo("2001:0db8:****");
        assertThat(DataMasker.maskIp("2001:db8::1")).isEqualTo("2001:db8:****");
        assertThat(DataMasker.maskIp("fe80::1")).isEqualTo("fe80::****");
        assertThat(DataMasker.maskIp("::1")).isEqualTo("::****");
        assertThat(DataMasker.maskIp("::")).isEqualTo("::****");
        assertThat(DataMasker.maskIp("not-an-ip")).isEqualTo("no****ip");
        // Non-IP text containing colons MUST fall back to maskGeneric rather than leaking
        assertThat(DataMasker.maskIp("http://x")).isEqualTo("ht****/x");
        assertThat(DataMasker.maskIp("a:b")).isEqualTo("a****");
    }

    @Test
    void masksIdCardsBankCardsAndNamesIncludingSurrogatePairs() {
        assertThat(DataMasker.maskIdCard("110101199001011234")).isEqualTo("110****1234");
        assertThat(DataMasker.maskIdCard("11010190010")).isEqualTo("110****0010"); // length 11 boundary
        assertThat(DataMasker.maskIdCard("12345678")).isEqualTo("12****78"); // short falls back to generic
        assertThat(DataMasker.maskIdCard("1234567890")).isEqualTo("12****90"); // length 10 falls back

        assertThat(DataMasker.maskBankCard("6222021234567890123")).isEqualTo("6222****0123");
        assertThat(DataMasker.maskBankCard("622202123456")).isEqualTo("6222****3456"); // length 12 boundary
        assertThat(DataMasker.maskBankCard("123456789")).isEqualTo("12****89"); // short falls back to generic
        assertThat(DataMasker.maskBankCard("12345678901")).isEqualTo("12****01"); // length 11 falls back

        assertThat(DataMasker.maskName("张")).isEqualTo("*");
        assertThat(DataMasker.maskName("张三")).isEqualTo("张*");
        assertThat(DataMasker.maskName("张小明")).isEqualTo("张*明");
        assertThat(DataMasker.maskName("欧阳修远")).isEqualTo("欧*远");
        // Rare CJK supplementary plane character (surrogate pair)
        String rare = "\uD840\uDC00";
        assertThat(DataMasker.maskName(rare + "明")).isEqualTo(rare + "*");
        assertThat(DataMasker.maskName("张" + rare + "三")).isEqualTo("张*三");
    }
}
