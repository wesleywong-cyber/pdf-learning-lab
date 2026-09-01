package com.wex.itext.signatures.chapter02;

// iText 核心类：摘要算法常量、PDF 读取与覆盖写入
import com.itextpdf.kernel.crypto.DigestAlgorithms;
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
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.Certificate;
// Bouncy Castle：第三方安全提供者，提供 JDK 不内置的密码学算法支持
import com.wex.itext.signatures.ClasspathUtil;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * 第2章第3节：对 PDF 文档中预定义的空白签名字段进行签名
 * <p>
 * 与 C2_01（创建新的签名外观）不同，本示例演示的是对 PDF 中已经存在的空白签名字段
 * （Form Field）进行签名。这种方式常用于 PDF 模板中预留了签名字段的场景。
 * <p>
 * 核心区别：
 * <ul>
 *   <li>C2_01：通过 {@code Rectangle} 手动定义签名外观区域，创建新的签名字段</li>
 *   <li>C2_03：通过 {@code setFieldName()} 关联文档中已有的空白签名字段，无需手动定义外观</li>
 * </ul>
 * <p>
 * 示例中同样使用了多种摘要算法和签名标准的组合，帮助对比不同配置对签名结果的影响。
 * <p>
 * 前置知识：
 * <ul>
 *   <li>C2_01 中的签名基本流程</li>
 *   <li>PDF 表单字段（Form Field）的概念</li>
 * </ul>
 */
public class C2_03_SignEmptyField {
    /** 签名后 PDF 文件的输出目录 */
    public static final String DEST = "temp/signatures/chapter02/";

    /** Classpath 资源路径：PKCS#12 密钥库（相对于 src/main/resources） */
    public static final String KEYSTORE = "encryption/certificate.p12";
    /** 源 PDF 文件的路径（相对于 src/main/resources） */
    public static final String SRC = "pdfs/hello_to_sign.pdf";

    /** 密钥库的访问密码（用于解保护私钥） */
    public static final char[] PASSWORD = "testpassphrase".toCharArray();

    /**
     * 签名后生成的结果文件名数组，共 4 个文件，
     * 分别对应不同的摘要算法和签名标准组合
     */
    public static final String[] RESULT_FILES = new String[] {
            "field_signed1.pdf",
            "field_signed2.pdf",
            "field_signed3.pdf",
            "field_signed4.pdf"
    };

    /**
     * 对 PDF 文档中预定义的空白签名字段执行数字签名
     * <p>
     * 与 C2_01 的 sign() 方法相比，核心区别在于：
     * <ul>
     *   <li>不使用 {@code Rectangle} 定义外观区域（外观由 PDF 模板中的字段定义决定）</li>
     *   <li>通过 {@code setFieldName()} 指定要签名的字段名称（必须与 PDF 中的字段名匹配）</li>
     *   <li>源 PDF 参数为文件路径（String），而非 InputStream</li>
     * </ul>
     *
     * @param src             源 PDF 文件路径（包含预定义空白签名字段）
     * @param name            PDF 中预定义签名字段的名称（必须与文档中的字段名一致）
     * @param dest            签名后 PDF 的输出路径
     * @param chain           证书链（从密钥库中获取，用于绑定签名者身份）
     * @param pk              私钥（用于生成数字签名）
     * @param digestAlgorithm 摘要算法名称，如 SHA-256、SHA-512、RIPEMD-160
     * @param provider        安全提供者名称（如 Bouncy Castle 的 "BC"）
     * @param subfilter       签名标准：CMS（通用）或 CAdES（欧洲长期归档标准）
     * @param reason          签名原因描述（嵌入到 PDF 签名字段中）
     * @param location        签名地点描述（嵌入到 PDF 签名字段中）
     * @throws GeneralSecurityException 密码学操作异常
     * @throws IOException              文件读写异常
     */
    public void sign(String src, String name, String dest, Certificate[] chain, PrivateKey pk, String digestAlgorithm,
            String provider, PdfSigner.CryptoStandard subfilter, String reason, String location)
            throws GeneralSecurityException, IOException {
        // 第一步：读取源 PDF 文件（该文件中已包含预定义的空白签名字段）
        PdfReader reader = new PdfReader(src);
        // 第二步：创建 PdfSigner，以覆盖写入模式准备签名
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties());

        // 第三步：构建签名属性（原因、地点），并通过 setFieldName 关联到文档中已有的签名字段
        SignerProperties signerProperties = new SignerProperties()
                .setReason(reason)
                .setLocation(location);
        // name 参数必须与 PDF 文档中预定义的空签名字段名称一致
        signerProperties.setFieldName(name);

        signer.setSignerProperties(signerProperties);

        // 设置是否复用签名前的字段外观：false 表示不使用旧外观作为签名背景（默认值为 false）
        signer.getSignatureField().setReuseAppearance(false);

        // 第四步：创建外部签名对象（基于私钥）和摘要计算对象（基于 Bouncy Castle）
        IExternalSignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        IExternalDigest digest = new BouncyCastleDigest();

        // 第五步：执行分离式签名（Detached Mode）
        // 参数说明：digest-摘要计算器, pks-签名器, chain-证书链,
        //           null-null-null-分别为 CRL/OCSP/TSAC（此处不使用）,
        //           0-估计签名大小, subfilter-签名标准（CMS 或 CAdES）
        signer.signDetached(digest, pks, chain, null, null, null, 0, subfilter);
    }

    /**
     * 主方法：加载密钥库并依次执行 4 种不同配置的签名字段签名
     * <p>
     * 4 次签名的配置对比：
     * <table>
     *   <tr><th>文件</th><th>摘要算法</th><th>签名标准</th></tr>
     *   <tr><td>field_signed1.pdf</td><td>SHA-256</td><td>CMS</td></tr>
     *   <tr><td>field_signed2.pdf</td><td>SHA-512</td><td>CMS</td></tr>
     *   <tr><td>field_signed3.pdf</td><td>SHA-256</td><td>CAdES</td></tr>
     *   <tr><td>field_signed4.pdf</td><td>RIPEMD-160</td><td>CAdES</td></tr>
     * </table>
     * 注意：所有签名都针对同一个预定义字段 "Signature1" 执行。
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

        // 加载 PKCS#12 密钥库，获取私钥和证书链
        KeyStore ks = KeyStore.getInstance("pkcs12", provider.getName());
        ks.load(new FileInputStream(ClasspathUtil.getResourcePath(KEYSTORE)), PASSWORD);
        // 获取密钥库中的第一个别名（本示例只有一个密钥条目）
        String alias = ks.aliases().nextElement();
        // 通过别名和密码提取私钥（用于签名）
        PrivateKey pk = (PrivateKey) ks.getKey(alias, PASSWORD);
        // 获取与该私钥对应的证书链（用于验证签名者身份）
        Certificate[] chain = ks.getCertificateChain(alias);

        // 依次执行 4 次签名，每次使用不同的摘要算法和/或签名标准
        // 所有签名都关联到 PDF 中名为 "Signature1" 的预定义空白签名字段
        C2_03_SignEmptyField app = new C2_03_SignEmptyField();
        // 签名 1：SHA-256 + CMS —— 最常见的组合，适用于大多数场景
        app.sign(SRC, "Signature1", DEST + RESULT_FILES[0], chain, pk, DigestAlgorithms.SHA256,
                provider.getName(), PdfSigner.CryptoStandard.CMS, "Test 1", "Ghent1");
        // 签名 2：SHA-512 + CMS —— 更强的摘要算法，安全性更高
        app.sign(SRC, "Signature1", DEST + RESULT_FILES[1], chain, pk, DigestAlgorithms.SHA512,
                provider.getName(), PdfSigner.CryptoStandard.CMS, "Test 2", "Ghent2");
//        // 签名 3：SHA-256 + CAdES —— CAdES 是欧洲标准的长期归档签名格式
//        app.sign(SRC, "Signature1", DEST + RESULT_FILES[2], chain, pk, DigestAlgorithms.SHA256,
//                provider.getName(), PdfSigner.CryptoStandard.CADES, "Test 3", "Ghent");
//        // 签名 4：RIPEMD-160 + CAdES —— 使用欧洲设计的 RIPEMD 摘要算法（需 Bouncy Castle 支持）
//        app.sign(SRC, "Signature1", DEST + RESULT_FILES[3], chain, pk, DigestAlgorithms.RIPEMD160,
//                provider.getName(), PdfSigner.CryptoStandard.CADES, "Test 4", "Ghent");
    }
}
