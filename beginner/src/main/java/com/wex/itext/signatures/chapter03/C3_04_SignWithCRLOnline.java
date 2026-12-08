package com.wex.itext.signatures.chapter03;

// iText 核心类：摘要算法常量、矩形区域、PDF 读取与覆盖写入
import com.itextpdf.kernel.crypto.DigestAlgorithms;
import com.itextpdf.kernel.geom.Rectangle;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.StampingProperties;
// iText 签名相关类：CRL 客户端、摘要/签名接口、签名器与签名属性
import com.itextpdf.signatures.BouncyCastleDigest;
import com.itextpdf.signatures.CrlClientOnline;
import com.itextpdf.signatures.ICrlClient;
import com.itextpdf.signatures.IExternalDigest;
import com.itextpdf.signatures.IExternalSignature;
import com.itextpdf.signatures.IOcspClient;
import com.itextpdf.signatures.ITSAClient;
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
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Properties;

// 项目工具：把 classpath 相对路径解析为文件系统绝对路径
import com.wex.itext.signatures.ClasspathUtil;
// Bouncy Castle：第三方安全提供者
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * 第3章第4节：手工指定 CRL 地址签名（CRL Online）
 * <p>
 * 与第3节只差一处：CRL 地址不再由证书的 CRLDP 扩展提供，而是在代码里直接给出。
 * 适用于三种情况：证书没写 CRLDP；证书里的地址不可达（被墙/下线）；
 * 内网需要用镜像的 CRL 服务。
 * <p>
 * 前置知识：
 * <ul>
 *   <li>CRL 必须与证书属于<b>同一个 CA</b>，拿 A 家 CA 的 CRL 查 B 家的证书是无效的</li>
 *   <li>需要的是 CRL 的下载地址（HTTP/HTTPS 或 file），不是本地文件；本地文件见第5节的 CrlClientOffline</li>
 *   <li>CRL 取不到时 iText 不会报错，只是签名里没有吊销信息</li>
 * </ul>
 * <p>
 * 核心要点：
 * <ol>
 *   <li>{@link CrlClientOnline} 的可变参数构造允许直接传入一个或多个 CRL 地址</li>
 *   <li>签名后 CRL 被写入 CMS 的 adbe-revocationInfoArchival 属性，验签方可离线判断吊销状态</li>
 * </ol>
 * <p>
 * 现实提示：下面的地址是 iText 原示例里 CAcert 的 CRL，本项目示例证书用不上；
 * 换真实证书时要查清该证书的 CRLDP 到底指向哪里。
 */
public class C3_04_SignWithCRLOnline {
    /** 签名结果的输出目录 */
    public static final String DEST = "./target/signatures/chapter03/";

    /**
     * 待签名的源 PDF。
     * <p>
     * 注意：这是文件系统相对路径，依赖 JVM 工作目录；本仓库中 hello.pdf 实际位于
     * {@code src/main/resources/pdfs/}，{@code src/test/resources/pdfs/} 下并不存在
     */
    public static final String SRC = "./src/test/resources/pdfs/hello.pdf";

    /** 签名后生成的结果文件名 */
    public static final String[] RESULT_FILES = new String[] {
            "hello_cacert_crl.pdf"
    };

    /**
     * 主方法：加载密钥库 → 指定 CRL 地址 → 签名
     * <p>
     * 执行流程：
     * <ol>
     *   <li>确保输出目录存在</li>
     *   <li>从 classpath 加载 key.properties，取得 p12 路径与口令</li>
     *   <li>注册 Bouncy Castle，打开 PKCS#12 密钥库，取出私钥与证书链</li>
     *   <li>创建 CRL 客户端并指定地址，放入集合</li>
     *   <li>调用 {@link #sign} 完成签名</li>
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
        // properties 里存的是 classpath 相对路径，必须先解析为文件系统绝对路径
        ks.load(new FileInputStream(ClasspathUtil.getResourcePath(path)), pass);
        String alias = ks.aliases().nextElement();
        PrivateKey pk = (PrivateKey) ks.getKey(alias, pass);
        Certificate[] chain = ks.getCertificateChain(alias);

        // 3. 手工指定 CRL 地址。注意两点：
        //    ① 地址由 CA 决定，每家 CA 不同，不能随便套用；
        //    ② 这个 CRL 必须覆盖当前证书（同一 CA 签发）
        //    下面的地址是 iText 原示例中 CAcert 的 CRL，本项目示例证书不适用
        ICrlClient crlClient = new CrlClientOnline("https://crl.cacert.org/revoke.crl");
        List<ICrlClient> crlList = new ArrayList<ICrlClient>();
        crlList.add(crlClient);

        new C3_04_SignWithCRLOnline().sign(SRC, DEST + RESULT_FILES[0], chain, pk, DigestAlgorithms.SHA256,
                provider.getName(), PdfSigner.CryptoStandard.CMS, "Test", "Ghent",
                crlList, null, null, 0);
    }

    /**
     * 对 PDF 执行签名（逻辑与第3节完全一致，区别只在 CRL 地址的来源）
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
     * @param crlList         CRL 客户端集合，本例含一个“地址手工指定”的客户端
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

        // 分离式签名：传入 crlList 后，iText 会调用该客户端下载 CRL 并写入签名
        signer.signDetached(digest, pks, chain, crlList, ocspClient, tsaClient, estimatedSize, subfilter);
    }
}
