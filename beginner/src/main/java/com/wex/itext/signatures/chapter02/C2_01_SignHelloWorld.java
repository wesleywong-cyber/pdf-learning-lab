package com.wex.itext.signatures.chapter02;

// iText 核心类：摘要算法常量、矩形区域、PDF 读取与覆盖写入
import com.itextpdf.kernel.crypto.DigestAlgorithms;
import com.itextpdf.kernel.geom.Rectangle;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.StampingProperties;
// iText 签名相关类：摘要计算、外部签名、签名器、私钥签名、签名属性
import com.itextpdf.signatures.BouncyCastleDigest;
import com.itextpdf.signatures.IExternalDigest;
import com.itextpdf.signatures.IExternalSignature;
import com.itextpdf.signatures.PdfSigner;
import com.itextpdf.signatures.PrivateKeySignature;
import com.itextpdf.signatures.SignerProperties;

// Java 标准库：文件操作、IO 流、安全与证书
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.Certificate;
// Bouncy Castle：第三方安全提供者，提供 JDK 不内置的密码学算法支持
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * 第2章第1节：对 PDF 文档进行数字签名（Hello World 示例）
 * <p>
 * 本示例演示了如何使用 iText 库对一个 PDF 文件进行数字签名。
 * 核心流程为：从 PKCS#12 密钥库中加载私钥和证书链，
 * 然后通过 {@link PdfSigner} 对 PDF 文档执行签名操作。
 * <p>
 * 示例中分别使用了不同的摘要算法（SHA-256、SHA-512、RIPEMD-160）
 * 和签名标准（CMS、CAdES）进行签名，帮助初学者理解各参数对签名结果的影响。
 * <p>
 * 前置知识：
 * <ul>
 *   <li>第1章的消息摘要（哈希）概念</li>
 *   <li>PKCS#12 密钥库（.p12 文件）的基本概念</li>
 *   <li>数字签名的基本原理（私钥签名，公钥验证）</li>
 * </ul>
 */
public class C2_01_SignHelloWorld {
    /** 签名后 PDF 文件的输出目录 */
    public static final String DEST = "temp/signatures/chapter02/";

    /** Classpath 资源路径：PKCS#12 密钥库（相对于 src/main/resources） */
    public static final String KEYSTORE = "encryption/certificate.p12";
    /** Classpath 资源路径：待签名的源 PDF 文件（相对于 src/main/resources） */
    public static final String SRC = "pdfs/hello.pdf";

    /** 密钥库的访问密码（用于解保护私钥） */
    public static final char[] PASSWORD = "testpassphrase".toCharArray();

    /**
     * 签名后生成的结果文件名数组，共 4 个文件，
     * 分别对应不同的摘要算法和签名标准组合
     */
    public static final String[] RESULT_FILES = new String[] {
            "hello_signed1.pdf",
            "hello_signed2.pdf",
            "hello_signed3.pdf",
            "hello_signed4.pdf"
    };

    /**
     * 对 PDF 文档执行数字签名的核心方法
     * <p>
     * 签名流程：
     * <ol>
     *   <li>使用 {@link PdfReader} 读取源 PDF 文件（支持文件路径或 InputStream）</li>
     *   <li>创建 {@link PdfSigner} 对象，以覆盖写入（Stamping）模式准备签名</li>
     *   <li>配置签名外观区域（页面上的矩形位置）和签名元信息（原因、地点）</li>
     *   <li>创建签名器（{@link PrivateKeySignature}）和摘要计算器（{@link BouncyCastleDigest}）</li>
     *   <li>调用 {@code signDetached} 执行分离式签名（Detached Signature）</li>
     * </ol>
     *
     * @param srcPdfStream  源 PDF 文件的输入流（可通过 Classpath 或文件系统获取）
     * @param dest          签名后 PDF 的输出路径
     * @param chain         证书链（从密钥库中获取，用于绑定签名者身份）
     * @param pk            私钥（用于生成数字签名）
     * @param digestAlgorithm 摘要算法名称，如 {@link DigestAlgorithms#SHA256}、{@link DigestAlgorithms#SHA512} 等
     * @param provider      安全提供者名称（如 Bouncy Castle 的 "BC"）
     * @param signatureType 签名标准：CMS（通用）或 CAdES（欧洲长期归档标准）
     * @param reason        签名原因描述（嵌入到 PDF 签名字段中，供阅读器显示）
     * @param location      签名地点描述（嵌入到 PDF 签名字段中，供阅读器显示）
     * @throws GeneralSecurityException 密码学操作异常（如密钥无效、算法不可用）
     * @throws IOException              文件读写异常
     */
    public void sign(InputStream srcPdfStream, String dest, Certificate[] chain, PrivateKey pk, String digestAlgorithm,
            String provider, PdfSigner.CryptoStandard signatureType, String reason, String location)
            throws GeneralSecurityException, IOException {
        // 第一步：通过 InputStream 读取源 PDF 文件（支持 Classpath 资源）
        PdfReader reader = new PdfReader(srcPdfStream);
        // 第二步：创建 PdfSigner，将签名写入到新的输出流中（StampingProperties 表示覆盖/追加模式）
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties());

        // 第三步：定义签名在页面上的可视化外观区域
        // Rectangle 参数依次为：左下角 x、左下角 y、宽度、高度（单位为 PDF 点，1 点 ≈ 1/72 英寸）
        Rectangle rect = new Rectangle(300, 100, 200, 100);
        // 构建签名属性：设置签名原因、地点、外观区域、所在页码和签名字段名
        SignerProperties signerProperties = new SignerProperties()
                .setReason(reason)
                .setLocation(location)
                .setPageRect(rect)
                .setPageNumber(1)
                .setFieldName("sig");
        signer.setSignerProperties(signerProperties);

        // 第四步：创建外部签名对象（基于私钥）和外部摘要计算对象（基于 Bouncy Castle）
        IExternalSignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        IExternalDigest digest = new BouncyCastleDigest();

        // 第五步：执行分离式签名（Detached Mode）
        // 参数说明：digest-摘要计算器, pks-签名器, chain-证书链,
        //           null-null-null-分别为 CRL/OCSP/TSAC（此处不使用）,
        //           0-估计签名大小, signatureType-签名标准（CMS 或 CAdES）
        signer.signDetached(digest, pks, chain, null, null, null, 0, signatureType);
    }

    /**
     * 从 Classpath 加载资源为 InputStream
     * <p>
     * Classpath 资源路径相对于 {@code src/main/resources} 目录，
     * 不依赖 JVM 工作目录，在任何环境下都能正确找到资源文件。
     *
     * @param resourcePath Classpath 资源路径，如 "pdfs/hello.pdf"
     * @return 资源文件的 InputStream
     * @throws IOException 资源未找到时抛出
     */
    private static InputStream getClasspathResource(String resourcePath) throws IOException {
        InputStream is = C2_01_SignHelloWorld.class.getClassLoader().getResourceAsStream(resourcePath);
        if (is == null) {
            throw new IOException("Classpath 资源未找到: " + resourcePath
                    + "\n请确认文件存在于 src/main/resources/ 目录下");
        }
        return is;
    }

    /**
     * 主方法：加载密钥库并依次执行 4 种不同配置的签名
     * <p>
     * 4 次签名的配置对比：
     * <table>
     *   <tr><th>文件</th><th>摘要算法</th><th>签名标准</th></tr>
     *   <tr><td>hello_signed1.pdf</td><td>SHA-256</td><td>CMS</td></tr>
     *   <tr><td>hello_signed2.pdf</td><td>SHA-512</td><td>CMS</td></tr>
     *   <tr><td>hello_signed3.pdf</td><td>SHA-256</td><td>CAdES</td></tr>
     *   <tr><td>hello_signed4.pdf</td><td>RIPEMD-160</td><td>CAdES</td></tr>
     * </table>
     *
     * @param args 命令行参数（本示例未使用）
     * @throws GeneralSecurityException 密码学操作异常
     * @throws IOException              文件读写异常
     */
    public static void main(String[] args) throws GeneralSecurityException, IOException {
        // 确保输出目录存在（含父目录）
        File file = new File(DEST);
        file.mkdirs();

        // 注册 Bouncy Castle 为安全提供者，使 JDK 能使用 BC 提供的密码学算法
        BouncyCastleProvider provider = new BouncyCastleProvider();
        Security.addProvider(provider);

        // 通过 Classpath 加载密钥库资源（不依赖工作目录）
        // KEYSTORE = "encryption/certificate.p12" 对应 src/main/resources/encryption/certificate.p12
        KeyStore ks = KeyStore.getInstance("pkcs12", provider.getName());
        ks.load(getClasspathResource(KEYSTORE), PASSWORD);
        // 获取密钥库中的第一个别名（本示例只有一个密钥条目）
        String alias = ks.aliases().nextElement();
        // 通过别名和密码提取私钥（用于签名）
        PrivateKey pk = (PrivateKey) ks.getKey(alias, PASSWORD);
        // 获取与该私钥对应的证书链（用于验证签名者身份）
        Certificate[] chain = ks.getCertificateChain(alias);

        // 通过 Classpath 加载源 PDF 资源（不依赖工作目录）
        // SRC = "pdfs/hello.pdf" 对应 src/main/resources/pdfs/hello.pdf
        InputStream pdfStream = getClasspathResource(SRC);

        // 依次执行 4 次签名，每次使用不同的摘要算法和/或签名标准
        C2_01_SignHelloWorld app = new C2_01_SignHelloWorld();
//        // 签名 1：SHA-256 + CMS —— 最常见的组合，适用于大多数场景
//        app.sign(pdfStream, DEST + RESULT_FILES[0], chain, pk, DigestAlgorithms.SHA256, provider.getName(),
//                PdfSigner.CryptoStandard.CMS, "Test 1", "Ghent");
        // 签名 2：SHA-512 + CMS —— 更强的摘要算法，安全性更高
        // 注意：每次签名需要重新加载 PDF 流（流只能读取一次）
        app.sign(getClasspathResource(SRC), DEST + RESULT_FILES[1], chain, pk, DigestAlgorithms.SHA512, provider.getName(),
                PdfSigner.CryptoStandard.CMS, "Test 2", "ChengDu");
//        // 签名 3：SHA-256 + CAdES —— CAdES 是欧洲标准的长期归档签名格式
//        app.sign(getClasspathResource(SRC), DEST + RESULT_FILES[2], chain, pk, DigestAlgorithms.SHA256, provider.getName(),
//                PdfSigner.CryptoStandard.CADES, "Test 3", "Ghent");
//        // 签名 4：RIPEMD-160 + CAdES —— 使用欧洲设计的 RIPEMD 摘要算法（需 Bouncy Castle 支持）
//        app.sign(getClasspathResource(SRC), DEST + RESULT_FILES[3], chain, pk, DigestAlgorithms.RIPEMD160, provider.getName(),
//                PdfSigner.CryptoStandard.CADES, "Test 4", "Ghent");
    }
}
