package com.wex.itext.signatures.chapter03;

// iText 核心类：摘要算法常量、矩形区域、PDF 读取与覆盖写入
import com.itextpdf.kernel.crypto.DigestAlgorithms;
import com.itextpdf.kernel.geom.Rectangle;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.StampingProperties;
// iText 签名相关类：离线 CRL 客户端、摘要/签名接口、签名器与签名属性
import com.itextpdf.signatures.BouncyCastleDigest;
import com.itextpdf.signatures.CrlClientOffline;
import com.itextpdf.signatures.ICrlClient;
import com.itextpdf.signatures.IExternalDigest;
import com.itextpdf.signatures.IExternalSignature;
import com.itextpdf.signatures.IOcspClient;
import com.itextpdf.signatures.ITSAClient;
import com.itextpdf.signatures.PdfSigner;
import com.itextpdf.signatures.PrivateKeySignature;
import com.itextpdf.signatures.SignerProperties;

// Java 标准库：IO 流、安全与证书（含 CRL 解析）
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Properties;

// 项目工具：把 classpath 相对路径解析为文件系统绝对路径
import com.wex.itext.signatures.ClasspathUtil;
// Bouncy Castle：第三方安全提供者
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * 第3章第5节：使用离线 CRL 文件签名（CRL Offline）
 * <p>
 * 前两节都要联网拉 CRL，本节直接用磁盘上已经下载好的 CRL 文件，
 * 适合内网、隔离环境，或需要把"用哪份 CRL"固定下来的审计场景。
 * <p>
 * 前置知识：
 * <ul>
 *   <li>CRL 是 DER 编码的二进制文件（PEM 格式需先转换），不是文本</li>
 *   <li>CRL 有有效期：`thisUpdate` ~ `nextUpdate`，过期的 CRL 等于没有，必须自己检查</li>
 *   <li>CRL 必须与证书同属一个 CA，否则查不到该证书的序列号</li>
 * </ul>
 * <p>
 * 核心要点：
 * <ol>
 *   <li>{@link CrlClientOffline} 只接收 CRL 的字节数组，**不做任何校验**，也不会联网</li>
 *   <li>因此必须自己用 {@link X509CRL} 检查 nextUpdate，并用 isRevoked 做一次自检</li>
 *   <li>其余签名流程与第3、4节完全一样</li>
 * </ol>
 */
public class C3_05_SignWithCRLOffline {
    /** 签名结果的输出目录 */
    public static final String DEST = "./target/test/resources/signatures/chapter03/";

    /**
     * 本地 CRL 文件路径（DER 格式）。
     * <p>
     * 注意：仓库中并没有这个文件，运行前需要自己从目标 CA 下载 CRL 放到该位置
     */
    public static final String CRLURL = "./src/test/resources/encryption/revoke.crl";

    /**
     * 待签名的源 PDF。
     * <p>
     * 注意：这是文件系统相对路径，依赖 JVM 工作目录；本仓库中 hello.pdf 实际位于
     * {@code src/main/resources/pdfs/} 下
     */
    public static final String SRC = "./src/test/resources/pdfs/hello.pdf";

    /** 签名后生成的结果文件名 */
    public static final String[] RESULT_FILES = new String[] {
            "hello_cacert_crl_offline.pdf"
    };

    /**
     * 主方法：加载密钥库 → 读入本地 CRL → 校验 CRL → 签名
     * <p>
     * 执行流程：
     * <ol>
     *   <li>确保输出目录存在</li>
     *   <li>从 classpath 加载 key.properties，打开 PKCS#12 密钥库</li>
     *   <li>把本地 CRL 文件读成字节数组（CrlClientOffline 需要的是字节，不是路径）</li>
     *   <li>用 X509CRL 检查 CRL 有效期，并确认证书是否已被吊销</li>
     *   <li>签名，把 CRL 一并嵌入</li>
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

        // 3. 把 CRL 文件读成字节数组。
        //    注意：必须按实际读到的长度写入（read 返回本次读取的字节数），
        //    否则最后一次不足 1024 字节时会把缓冲区里的旧数据一并写入，得到损坏的 CRL
        FileInputStream is = new FileInputStream(CRLURL);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        byte[] buf = new byte[1024];
        int read;
        while ((read = is.read(buf)) != -1) {
            baos.write(buf, 0, read);
        }

        // 4. 离线客户端只接收 CRL 字节，不联网、不校验，所以下面两步必须自己做：
        //    ① 看 CRL 是否已过期（nextUpdate 早于当前时间就不能用）
        //    ② 确认待签名的证书不在吊销列表里（在的话就不应该再签）
        ICrlClient crlClient = new CrlClientOffline(baos.toByteArray());
        List<ICrlClient> crlList = new ArrayList<ICrlClient>();
        crlList.add(crlClient);

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509CRL crl = (X509CRL) cf.generateCRL(new FileInputStream(CRLURL));
        System.out.println("CRL 有效期至（nextUpdate）: " + crl.getNextUpdate());
        System.out.println("证书是否已被吊销: " + crl.isRevoked(chain[0]));

        new C3_05_SignWithCRLOffline().sign(SRC, DEST + RESULT_FILES[0], chain, pk, DigestAlgorithms.SHA256,
                provider.getName(), PdfSigner.CryptoStandard.CMS, "Test", "Ghent",
                crlList, null, null, 0);
    }

    /**
     * 对 PDF 执行签名（流程同前，CRL 来自本地文件而非网络）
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
     * @param crlList         CRL 客户端集合，本例为基于本地文件的 CrlClientOffline
     * @param ocspClient      OCSP 客户端，本例传 null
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

        // 分离式签名：crlList 里的离线 CRL 会被直接嵌入签名
        signer.signDetached(digest, pks, chain, crlList, ocspClient, tsaClient, estimatedSize, subfilter);
    }
}
