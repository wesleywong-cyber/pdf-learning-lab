package com.wex.itext.signatures.chapter03;

// iText 核心类：摘要算法常量、矩形区域、PDF 读取与覆盖写入
import com.itextpdf.kernel.crypto.DigestAlgorithms;
import com.itextpdf.kernel.geom.Rectangle;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.StampingProperties;
// iText 签名相关类：OCSP 客户端、摘要/签名接口、签名器与签名属性
import com.itextpdf.signatures.BouncyCastleDigest;
import com.itextpdf.signatures.ICrlClient;
import com.itextpdf.signatures.IExternalDigest;
import com.itextpdf.signatures.IExternalSignature;
import com.itextpdf.signatures.IOcspClient;
import com.itextpdf.signatures.ITSAClient;
import com.itextpdf.signatures.OcspClientBouncyCastle;
import com.itextpdf.signatures.PdfSigner;
import com.itextpdf.signatures.PrivateKeySignature;
import com.itextpdf.signatures.SignerProperties;

// Java 标准库：文件与 IO 流、安全与证书、集合与配置
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.Certificate;
import java.util.Collection;
import java.util.Properties;

// 项目工具：把 classpath 相对路径解析为文件系统绝对路径
import com.wex.itext.signatures.ClasspathUtil;
// Bouncy Castle：第三方安全提供者
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * 第3章第7节：用 OCSP 查吊销并签名（OCSP）
 * <p>
 * 与前面 CRL 系列的区别：不再下载整份吊销列表，而是对每张证书发一次 OCSP 请求，
 * 拿到一张“这张证书当前是什么状态”的带签名响应，再把它嵌入 PDF。
 * <p>
 * 前置知识：
 * <ul>
 *   <li>OCSP（RFC 6960）响应有四种：good / revoked / unknown / tryLater</li>
 *   <li>地址来自证书的 AIA 扩展（第6节用 getOCSPURL 读的就是它），证书没声明时无法查询</li>
 *   <li>响应本身带签名，验签方可离线校验真伪，因此可以放心嵌入文档长期保存</li>
 * </ul>
 * <p>
 * 核心要点：
 * <ol>
 *   <li>{@link OcspClientBouncyCastle} 是 iText 的默认 OCSP 实现，一行构造即可用</li>
 *   <li>与 CRL 一样是“尽力而为”：查不到不报错，只是签名里没有吊销证据</li>
 *   <li>实际项目建议 CRL 与 OCSP 两个都传，让验签方按自己支持的方式取用</li>
 * </ol>
 */
public class C3_07_SignWithOCSP {
    /** 签名结果的输出目录 */
    public static final String DEST = "./target/test/resources/signatures/chapter03/";

    /**
     * 待签名的源 PDF。
     * <p>
     * 注意：这是文件系统相对路径，依赖 JVM 工作目录；本仓库中 hello.pdf 实际位于
     * {@code src/main/resources/pdfs/} 下
     */
    public static final String SRC = "./src/test/resources/pdfs/hello.pdf";

    /** 签名后生成的结果文件名 */
    public static final String[] RESULT_FILES = new String[] {
            "hello_cacert_ocsp.pdf"
    };

    /**
     * 主方法：加载密钥库 → 创建 OCSP 客户端 → 签名
     * <p>
     * 执行流程：
     * <ol>
     *   <li>确保输出目录存在</li>
     *   <li>从 classpath 加载 key.properties，打开 PKCS#12 密钥库</li>
     *   <li>创建 OCSP 客户端（地址由客户端从证书的 AIA 扩展自行获取）</li>
     *   <li>调用 {@link #sign} 完成签名，crlList 传 null 表示本次只用 OCSP</li>
     * </ol>
     *
     * @param args 命令行参数（未使用）
     */
    public static void main(String[] args) throws IOException, GeneralSecurityException {
        File file = new File(DEST);
        file.mkdirs();

        Properties properties = new Properties();

        // 1. 读取配置：PRIVATE 为 p12 的 classpath 路径，PASSWORD 为访问口令
        properties.load(new FileInputStream(ClasspathUtil.getResourcePath("encryption/key.properties")));
        String path = properties.getProperty("PRIVATE");
        char[] pass = properties.getProperty("PASSWORD").toCharArray();

        // 2. 注册 Bouncy Castle 并打开 PKCS#12 密钥库
        BouncyCastleProvider provider = new BouncyCastleProvider();
        Security.addProvider(provider);
        KeyStore ks = KeyStore.getInstance("pkcs12", provider.getName());
        ks.load(new FileInputStream(ClasspathUtil.getResourcePath(path)), pass);
        String alias = ks.aliases().nextElement();
        PrivateKey pk = (PrivateKey) ks.getKey(alias, pass);
        Certificate[] chain = ks.getCertificateChain(alias);

        // 3. 创建 OCSP 客户端。
        //    无参构造即可：地址从证书 AIA 扩展里读，单次 HTTP 请求只查一张证书。
        //    （旧版 API 允许传入一个 verifier 校验响应签名；本示例不做额外校验，用默认构造）
        IOcspClient ocspClient = new OcspClientBouncyCastle();

        new C3_07_SignWithOCSP().sign(SRC, DEST + RESULT_FILES[0], chain, pk,
                DigestAlgorithms.SHA256, provider.getName(),
                PdfSigner.CryptoStandard.CMS, "Test", "Ghent",
                null, ocspClient, null, 0);
    }

    /**
     * 对 PDF 执行签名（与 CRL 系列相同的流程，吊销证据换成了 OCSP 响应）
     *
     * @param src             源 PDF 路径
     * @param dest            签名后 PDF 的输出路径
     * @param chain           证书链：终端实体 → 中间 CA →（可选）根 CA
     * @param pk              签名者私钥
     * @param digestAlgorithm 摘要算法，如 SHA256
     * @param provider        安全提供者名称（Bouncy Castle）
     * @param subfilter       签名格式：CMS 或 CAdES
     * @param reason          签名原因（写入签名字典）
     * @param location        签名地点（写入签名字典）
     * @param crlList         CRL 客户端集合，本例传 null（只用 OCSP）
     * @param ocspClient      OCSP 客户端，本例的吊销证据来源
     * @param tsaClient       时间戳客户端，本例传 null
     * @param estimatedSize   签名容器预留字节数，0 表示自动估算
     */
    public void sign(String src, String dest, Certificate[] chain, PrivateKey pk,
            String digestAlgorithm, String provider, PdfSigner.CryptoStandard subfilter,
            String reason, String location, Collection<ICrlClient> crlList,
            IOcspClient ocspClient, ITSAClient tsaClient, int estimatedSize)
            throws GeneralSecurityException, IOException {
        PdfReader reader = new PdfReader(src);
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties());

        // 签名在页面上的可见区域：左下角 (36,648)，宽 200 高 100（单位：点）
        Rectangle rect = new Rectangle(36, 648, 200, 100);
        SignerProperties signerProperties = new SignerProperties()
                .setReason(reason)
                .setLocation(location)
                .setPageRect(rect)
                .setPageNumber(1)
                .setFieldName("sig");
        signer.setSignerProperties(signerProperties);

        // 摘要本地算，签名值用私钥生成
        IExternalSignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        IExternalDigest digest = new BouncyCastleDigest();

        // 分离式签名：传入 ocspClient 后，iText 会请求响应并写入签名
        signer.signDetached(digest, pks, chain, crlList, ocspClient, tsaClient, estimatedSize, subfilter);
    }
}
