package com.wex.itext.signatures.chapter01;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.io.File;
import java.io.UnsupportedEncodingException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.Security;
import java.util.Arrays;

/**
 * 第1章第1节：使用 JDK 默认的 MessageDigest 计算消息摘要（哈希值）
 * <p>
 * 本示例演示了如何使用 Java 标准库中的 {@link MessageDigest} 类，
 * 对密码文本分别使用 MD5、SHA-1、SHA-224、SHA-256、SHA-384、SHA-512
 * 以及 RIPEMD 系列算法进行摘要计算，并验证密码是否匹配。
 * <p>
 * 这是学习 PDF 数字签名的基础——理解消息摘要是理解签名机制的前提。
 */
public class C1_01_DigestDefault {
    /** 输出目录路径，用于存放生成的测试文件 */
    public static final String DEST = "temp/test/resources/signatures/chapter01/";

    /**
     * 预期的控制台输出结果，包含各算法对字符串 "password" 的摘要值，
     * 以及用 "password" 和 "secret" 进行密码校验的布尔结果。
     * RIPEMD 系列算法在标准 JDK 中不可用，因此预期输出为异常信息。
     */
    public static final String EXPECTED_OUTPUT = "Digest using MD5: 16\n" +
            "Digest: 5f4dcc3b5aa765d61d8327deb882cf99\n" +
            "Is the password 'password'? true\n" +
            "Is the password 'secret'? false\n" +
            "Digest using SHA-1: 20\n" +
            "Digest: 5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8\n" +
            "Is the password 'password'? true\n" +
            "Is the password 'secret'? false\n" +
            "Digest using SHA-224: 28\n" +
            "Digest: d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01\n" +
            "Is the password 'password'? true\n" +
            "Is the password 'secret'? false\n" +
            "Digest using SHA-256: 32\n" +
            "Digest: 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8\n" +
            "Is the password 'password'? true\n" +
            "Is the password 'secret'? false\n" +
            "Digest using SHA-384: 48\n" +
            "Digest: a8b64babd0aca91a59bdbb7761b421d4f2bb38280d3a75ba0f21f2bebc4558" +
            "3d446c598660c94ce680c47d19c30783a7\n" +
            "Is the password 'password'? true\n" +
            "Is the password 'secret'? false\n" +
            "Digest using SHA-512: 64\n" +
            "Digest: b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb980b" +
            "1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86\n" +
            "Is the password 'password'? true\n" +
            "Is the password 'secret'? false\n" +
            "RIPEMD128 MessageDigest not available\n" +
            "RIPEMD160 MessageDigest not available\n" +
            "RIPEMD256 MessageDigest not available\n";

    /** 存储计算后的摘要字节数组 */
    protected byte[] digest;
    /** 消息摘要对象，用于执行哈希计算 */
    protected MessageDigest messageDigest;

    /**
     * 构造方法：根据指定算法和安全提供者创建消息摘要实例
     *
     * @param password  待计算摘要的密码文本
     * @param algorithm 摘要算法名称，如 "MD5"、"SHA-256" 等
     * @param provider  安全提供者名称，为 null 时使用 JDK 默认提供者
     * @throws GeneralSecurityException    算法不可用时抛出
     * @throws UnsupportedEncodingException 字符编码不支持时抛出
     */
    protected C1_01_DigestDefault(String password, String algorithm, String provider) throws GeneralSecurityException,
            UnsupportedEncodingException {
        // 如果未指定安全提供者，则使用 JDK 默认提供者获取 MessageDigest 实例
        if (provider == null) {
            messageDigest = MessageDigest.getInstance(algorithm);
        } else {
            // 使用指定的安全提供者获取 MessageDigest 实例
            messageDigest = MessageDigest.getInstance(algorithm, "BC");
        }
        // 将密码按 UTF-8 编码为字节数组，并计算其消息摘要
        digest = messageDigest.digest(password.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * 工厂方法：使用默认安全提供者创建实例（简化调用）
     *
     * @param password  待计算摘要的密码文本
     * @param algorithm 摘要算法名称
     * @return 新的 C1_01_DigestDefault 实例
     */
    public static C1_01_DigestDefault getInstance(String password, String algorithm) throws GeneralSecurityException,
            UnsupportedEncodingException {
        return new C1_01_DigestDefault(password, algorithm, null);
    }

    /**
     * 主方法：创建输出目录并运行所有摘要算法测试
     */
    public static void main(String[] args) {
//        File file = new File(DEST);
//        // 确保输出目录存在（含父目录）
//        file.mkdirs();
        Security.addProvider(new BouncyCastleProvider());
        testAll();
    }

    /**
     * 依次测试所有支持的摘要算法：
     * MD5、SHA-1、SHA-224、SHA-256、SHA-384、SHA-512，
     * 以及 JDK 标准环境下通常不可用的 RIPEMD128/160/256
     */
    public static void testAll() {
        showTest("MD5");
//        showTest("SHA-1");
//        showTest("SHA-224");
        showTest("SHA-256");
//        showTest("SHA-384");
//        showTest("SHA-512");
//        showTest("RIPEMD128");
//        showTest("RIPEMD160");
        /**
         * RIPEMD 与 SHA 系列的对比
         * 设计独立：RIPEMD 的设计完全独立于美国的 SHA 系列（NIST），提供了算法多样性，避免对单一设计体系的依赖
         * 安全性相当：RIPEMD-256 的安全强度与 SHA-256 类似，但实际应用中 SHA 系列更为主流
         * 性能相近：两者在性能上差异不大
         */
        showTest("RIPEMD256");
    }

    /**
     * 对指定算法执行摘要测试：计算密码 "password" 的摘要，
     * 打印摘要长度（字节数）、十六进制摘要值，
     * 并分别验证 "password" 和 "secret" 是否与原始摘要匹配
     *
     * @param algorithm 摘要算法名称
     */
    public static void showTest(String algorithm) {
        try {
            // 使用 "password" 作为测试密码创建摘要实例
            C1_01_DigestDefault app = getInstance("password", algorithm);
            // 输出摘要算法名称及摘要字节长度
            System.out.println("Digest using " + algorithm + ": " + app.getDigestSize());
            // 输出摘要的十六进制字符串表示
            System.out.println("Digest: " + app.getDigestAsHexString());
            // 验证正确密码 "password" 是否匹配（预期 true）
            System.out.println("Is the password 'password'? " + app.checkPassword("password"));
            // 验证错误密码 "secret" 是否匹配（预期 false）
            System.out.println("Is the password 'secret'? " + app.checkPassword("secret"));
        } catch (Exception exc) {
            // 算法不可用时（如 RIPEMD 系列），打印异常信息
            System.out.println(exc.getMessage());
        }
    }

    /**
     * 获取摘要的字节长度
     *
     * @return 摘要字节数组的长度
     */
    public int getDigestSize() {
        return digest.length;
    }

    /**
     * 将摘要字节数组转换为十六进制字符串表示
     * <p>
     * 使用 {@link BigInteger} 的构造方法将字节数组转为正整数，
     * 再以 16 进制输出（前导零会被省略）
     *
     * @return 摘要的十六进制字符串
     */
    public String getDigestAsHexString() {
        // 参数 1 表示正数符号，避免字节数组最高位为 1 时被解释为负数
        return new BigInteger(1, digest).toString(16);
    }

    /**
     * 校验给定密码是否与原始密码具有相同的消息摘要
     * <p>
     * 原理：对传入的密码重新计算摘要，然后与存储的摘要进行逐字节比较。
     * 如果两者一致，说明密码相同（基于哈希函数的抗碰撞性）。
     *
     * @param password 待校验的密码文本
     * @return 密码匹配返回 true，否则返回 false
     */
    public boolean checkPassword(String password) {
        // 对传入密码重新计算摘要，并与原始摘要进行字节数组比较
        return Arrays.equals(digest, messageDigest.digest(password.getBytes()));
    }
}