package com.wex.itext.signatures.chapter03;

// iText 核心类：摘要算法常量、矩形区域、PDF 读取与覆盖写入
import com.itextpdf.kernel.crypto.DigestAlgorithms;
import com.itextpdf.kernel.geom.Rectangle;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.StampingProperties;
// iText 签名相关类：摘要计算、吊销状态查询（CRL/OCSP）、时间戳、签名器、私钥签名、签名属性
import com.itextpdf.signatures.BouncyCastleDigest;
import com.itextpdf.signatures.ICrlClient;
import com.itextpdf.signatures.IExternalDigest;
import com.itextpdf.signatures.IExternalSignature;
import com.itextpdf.signatures.IOcspClient;
import com.itextpdf.signatures.ITSAClient;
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
import java.util.Collection;
import java.util.Properties;

// 项目工具：将 Classpath 相对路径解析为文件系统绝对路径
import com.wex.itext.signatures.ClasspathUtil;
// Bouncy Castle：第三方安全提供者，提供 JDK 不内置的密码学算法支持
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * 第3章第1节：使用 CA 签发的证书对 PDF 进行签名
 * <p>
 * 与第2章使用自签名证书（Self-Signed Certificate）不同，本示例加载的是
 * 由 CA（Certificate Authority，证书颁发机构）签发的证书，并以
 * PKCS#12 密钥库（.p12 文件）的形式携带完整证书链：
 * <b>终端实体证书（leaf） → 中间 CA 证书（intermediate） → 根 CA 证书（root）</b>。
 * <p>
 * 为什么"链"比"证书"重要：
 * <ul>
 *   <li>自签名证书只能自己证明自己，第三方阅读器无法把签发者追溯到任何受信任的根，
 *       于是提示"签名者身份未知"或"签名有效性未知"</li>
 *   <li>CA 签发的证书可以把信任一路向上传递，直到操作系统 / 浏览器 / Acrobat
 *       内置的信任锚（Trust Anchor）</li>
 *   <li>因此只有 CA 签发的证书才能真正实现第三方可验证性与不可否认性（Non-repudiation）</li>
 * </ul>
 * <p>
 * 核心要点：
 * <ol>
 *   <li>从 PKCS#12 中取出私钥（{@code getKey}）与完整证书链（{@code getCertificateChain}）</li>
 *   <li>把整条链交给 {@code signDetached}，iText 会原样写入 CMS/PKCS#7 的
 *       {@code SignedData.certificates} 集合</li>
 *   <li>签名 API 与自签名场景完全一致，差别只在「证书来源」与「链是否完整」</li>
 * </ol>
 * <p>
 * 前置知识（CA 与信任链）：
 * <ul>
 *   <li><b>CA 的职责</b>：为申请者的公钥"背书"—— 校验证件材料后，用 CA 自己的私钥
 *       对申请者证书的内容签名，从而证明"这把公钥确实属于这个人/这个组织"</li>
 *   <li><b>链的顺序</b>：必须是从下往上的 {@code leaf → intermediate → root}。
 *       顺序错乱或缺中间证书，验签方就无法补齐路径，签名会显示为不可信</li>
 *   <li><b>信任锚</b>：根证书是自签名的（Subject 与 Issuer 相同），它本身不需要谁来证明，
 *       其可信度来自"被预装进系统信任库 / Acrobat 的 AATL 信任列表"这一事实。
 *       所以根证书可随 PDF 一起传，也可不传（验签方本地通常已有）</li>
 *   <li><b>验签三要素</b>：① 内容完整性（文档签名后未被篡改）
 *       ② 签名者身份（证书 Subject 与私钥确实对应）
 *       ③ 链是否可信（能否一路追到受信任的根，且证书在签名时未过期、未被吊销）</li>
 * </ul>
 */
public class C3_01_SignWithCAcert {
    /** 签名后 PDF 文件的输出目录 */
    public static final String DEST = "temp/signatures/chapter03/";

    /**
     * 待签名的源 PDF 文件。
     * <p>
     * 注意：这里是<b>文件系统相对路径</b>（相对 JVM 工作目录），而不是 Classpath 路径，
     * 运行时需保证工作目录正确。项目其他示例已改为通过 Classpath 流读取，更为稳健。
     */
    public static final String SRC = "pdfs/hello.pdf";

    /** 签名后生成的结果文件名数组（本示例仅一种配置） */
    public static final String[] RESULT_FILES = new String[] {
            "hello_cacert.pdf"
    };

    /**
     * 对 PDF 文档执行数字签名的核心方法
     * <p>
     * 签名流程：
     * <ol>
     *   <li>使用 {@link PdfReader} 读取源 PDF 文件</li>
     *   <li>创建 {@link PdfSigner}，以覆盖写入（Stamping）模式准备签名</li>
     *   <li>配置签名外观区域（页面上的矩形位置）与签名元信息（原因、地点）</li>
     *   <li>创建签名器（{@link PrivateKeySignature}）与摘要计算器（{@link BouncyCastleDigest}）</li>
     *   <li>调用 {@code signDetached} 执行分离式签名（Detached Signature）</li>
     * </ol>
     *
     * @param src   源 PDF 文件路径
     * @param dest  签名后 PDF 的输出路径
     * @param chain 证书链，顺序为 终端实体证书 → 中间 CA 证书 →（可选）根 CA 证书。
     *              验签方靠它补齐信任路径，缺了中间证书会验不过
     * @param pk    私钥，用于生成数字签名（只有它才能代表"签名者本人"）
     * @param digestAlgorithm 摘要算法名称，如 {@link DigestAlgorithms#SHA256}
     * @param provider        安全提供者名称（如 Bouncy Castle 的 "BC"）
     * @param subfilter       签名标准：{@code CMS}（通用，adbe.pkcs7.detached）
     *                        或 {@code CAdES}（欧洲长期归档标准）
     * @param reason          签名原因描述（写入 PDF 签名字段，供阅读器显示）
     * @param location        签名地点描述（写入 PDF 签名字段，供阅读器显示）
     * @param crlList         CRL（证书吊销列表）客户端集合，用于检查证书是否已被 CA 吊销；
     *                        本示例传 {@code null}，表示不做吊销状态检查
     * @param ocspClient      OCSP（在线证书状态协议）客户端，是比 CRL 更实时的吊销查询方式；
     *                        本示例传 {@code null}
     * @param tsaClient       TSA（时间戳权威）客户端，用于给签名加盖可信时间戳，
     *                        证明"签名发生在证书有效期之内"，是长期验证（LTV）的前提；
     *                        本示例传 {@code null}
     * @param estimatedSize   预留的签名容器字节数；0 表示由 iText 按证书链长度自动估算
     * @throws GeneralSecurityException 密码学操作异常（如密钥无效、算法不可用）
     * @throws IOException              文件读写异常
     */
    public void sign(String src, String dest, Certificate[] chain, PrivateKey pk,
                     String digestAlgorithm, String provider, PdfSigner.CryptoStandard subfilter,
                     String reason, String location, Collection<ICrlClient> crlList,
                     IOcspClient ocspClient, ITSAClient tsaClient, int estimatedSize)
            throws GeneralSecurityException, IOException {
        PdfReader reader = new PdfReader(src);
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties());

        // 第一步：定义签名在页面上的可视化外观区域
        // Rectangle 参数依次为：左下角 x、左下角 y、宽度、高度（单位为 PDF 点，1 点 ≈ 1/72 英寸）
        Rectangle rect = new Rectangle(36, 648, 200, 100);
        // 构建签名属性：字段名、签名原因、签名地点、外观区域、所在页码
        SignerProperties signerProperties = new SignerProperties()
                .setFieldName("sig")
                .setReason(reason)
                .setLocation(location)
                // 指定字段被签名之前的既有外观是否作为背景保留下来。
                // "false" 是默认值：即不保留旧外观，直接用新的签名外观覆盖
                .setPageRect(rect)
                .setPageNumber(1);
        signer.setSignerProperties(signerProperties);
        signer.getSignatureField().setReuseAppearance(false);

        // 第二步：创建外部签名对象（基于私钥）与外部摘要计算对象（基于 Bouncy Castle）
        IExternalSignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        IExternalDigest digest = new BouncyCastleDigest();

        // 第三步：执行分离式签名（Detached Mode）
        // 使用私钥和证书链进行签名：chain 包含从终端实体到 CA 根的完整信任路径，
        // iText 会把整条链写进 CMS 的 SignedData.certificates，
        // 这样验签方即使本地没有中间 CA 证书，也能从 PDF 里取出来拼出完整信任路径
        signer.signDetached(digest, pks, chain, crlList, ocspClient, tsaClient, estimatedSize, subfilter);
    }

    /**
     * 主方法：从 PKCS#12 密钥库加载 CA 签发的证书链与私钥，然后签名
     * <p>
     * 执行流程：
     * <ol>
     *   <li>确保输出目录存在</li>
     *   <li>读取 signkey.properties，取得 p12 文件路径与访问口令</li>
     *   <li>注册 Bouncy Castle 安全提供者</li>
     *   <li>以 PKCS#12 类型打开密钥库，取出别名对应的私钥与证书链</li>
     *   <li>调用 {@link #sign} 完成签名</li>
     * </ol>
     *
     * @param args 命令行参数（本示例未使用）
     * @throws GeneralSecurityException 密码学操作异常
     * @throws IOException              文件读写异常
     */
    public static void main(String[] args) throws IOException, GeneralSecurityException {
        // 确保输出目录存在（含父目录）
        File file = new File(DEST);
        file.mkdirs();

        Properties properties = new Properties();

        /* 按原始示例的设计意图，这个配置文件里应存放属于用户本人的 CA 签发证书。
         * 但当前项目中它指向的是一个简单的自签名证书（p12 格式），仅作为占位样例使用。
         * 换言之：本示例的「代码路径」演示的是 CA 签发证书的加载与使用方式，
         * 「实际文件」则用自签名证书代替，这样无需真实 CA 也能跑通全流程。
         */
        properties.load(new FileInputStream(ClasspathUtil.getResourcePath("encryption/signkey.properties")));

        // 从配置中读取 p12 密钥库的路径（取值如 encryption/certificate.p12）
        String path = properties.getProperty("PRIVATE");

        // 从配置中读取口令。PKCS#12 有两个口令：
        // storepass（保护整个文件）与 keypass（保护私钥条目），此处复用同一个值
        char[] pass = properties.getProperty("PASSWORD").toCharArray();

        // 注册 Bouncy Castle 为安全提供者，使 JDK 能使用 BC 提供的密码学算法
        BouncyCastleProvider provider = new BouncyCastleProvider();
        Security.addProvider(provider);

        // 以 PKCS#12 类型打开密钥库。
        // 打开动作本身就是用口令解密容器并校验 MAC —— 口令错误会在此处直接抛出异常
        KeyStore ks = KeyStore.getInstance("pkcs12", provider.getName());
        ks.load(new FileInputStream(ClasspathUtil.getResourcePath(path)), pass);
        // 取出密钥库中的第一个别名（本示例只有一个身份条目）
        String alias = ks.aliases().nextElement();
        // 私钥用于生成签名；证书链用于让验签方确认"签名者是谁、是否可信"
        // 注意：这里的链来自 CA 签发，而不是自签名，这是与第2章的本质区别
        PrivateKey pk = (PrivateKey) ks.getKey(alias, pass);
        Certificate[] chain = ks.getCertificateChain(alias);

        // 执行签名：SHA-256 摘要 + CMS 签名标准；
        // crlList / ocspClient / tsaClient 均传 null —— 生产环境应补上，
        // 否则验签方无法判断证书是否已被吊销，也无法证明签名时刻证书仍然有效
        new C3_01_SignWithCAcert().sign(SRC, DEST + RESULT_FILES[0], chain, pk,
                                        DigestAlgorithms.SHA256, provider.getName(), PdfSigner.CryptoStandard.CMS,
                                        "Test", "Ghent", null, null, null, 0);
    }
}