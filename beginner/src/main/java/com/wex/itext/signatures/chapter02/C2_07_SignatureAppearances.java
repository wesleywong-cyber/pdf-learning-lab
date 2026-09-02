package com.wex.itext.signatures.chapter02;

import com.itextpdf.forms.form.element.SignatureFieldAppearance;
import com.itextpdf.io.image.ImageData;
import com.itextpdf.io.image.ImageDataFactory;
import com.itextpdf.kernel.crypto.DigestAlgorithms;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.StampingProperties;
import com.itextpdf.signatures.BouncyCastleDigest;
import com.itextpdf.signatures.IExternalDigest;
import com.itextpdf.signatures.PdfSigner;
import com.itextpdf.signatures.PrivateKeySignature;
import com.itextpdf.signatures.SignerProperties;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.Certificate;

import com.wex.itext.signatures.ClasspathUtil;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * 第二章示例 7：SignatureFieldAppearance.setContent() 的四种重载形式对比
 * <p>
 * 本类通过 sign1 ~ sign4 四个方法，分别演示 {@link SignatureFieldAppearance#setContent}
 * 的四种重载方式，展示签名区域中不同内容类型的渲染效果：
 * <ul>
 *   <li>sign1 — 仅描述文本：{@code setContent(String)}</li>
 *   <li>sign2 — 名称 + 描述文本：{@code setContent(String, String)}</li>
 *   <li>sign3 — 描述文本 + 图像：{@code setContent(String, ImageData)}</li>
 *   <li>sign4 — 仅图像：{@code setContent(ImageData)}</li>
 * </ul>
 * 与 C2_06 不同，本例聚焦于 setContent 的简洁 API，不涉及字体、背景图片等高级定制。
 */
public class C2_07_SignatureAppearances {
    /** 签名后 PDF 文件的输出目录 */
    public static final String DEST = "temp/signatures/chapter02/";

    /** Classpath 资源路径：PKCS#12 密钥库（相对于 src/main/resources） */
    public static final String KEYSTORE = "encryption/certificate.p12";
    /** 源 PDF 文件的路径（相对于 src/main/resources） */
    public static final String SRC = "pdfs/hello_to_sign.pdf";
    /** Classpath 资源路径：签名区域显示的图像文件（相对于 src/main/resources） */
    public static final String IMG = "img/1t3xt.gif";

    /** PKCS#12 密钥库的访问密码 */
    public static final char[] PASSWORD = "testpassphrase".toCharArray();

    /** 四个签名方法对应的输出文件名 */
    public static final String[] RESULT_FILES = new String[] {
            "signature_appearance_1.pdf",
            "signature_appearance_2.pdf",
            "signature_appearance_3.pdf",
            "signature_appearance_4.pdf"
    };

    /**
     * 签名外观示例 1：仅显示描述文本
     * <p>
     * 演示 {@link SignatureFieldAppearance#setContent(String)} 的用法：
     * 只传入一段描述文本 "Signed by iText"，签名区域仅渲染该描述文字。
     * 这是 {@code setContent} 最简单的重载形式。
     */
    public void sign1(String src, String name, String dest, Certificate[] chain, PrivateKey pk, String digestAlgorithm,
            String provider, PdfSigner.CryptoStandard subfilter, String reason, String location)
            throws GeneralSecurityException, IOException {
        PdfReader reader = new PdfReader(src);
        // 使用 StampingProperties 以追加（盖章）模式打开 PDF，不会覆盖原有内容
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties());

        // 构建签名属性：设置签名原因（reason）和签名地点（location）
        SignerProperties signerProps = new SignerProperties()
            .setReason(reason)
            .setLocation(location);

        // 关联到文档中已有的签名字段（字段名需与 PDF 中预定义的字段名一致）
        signerProps.setFieldName(name);

        // 创建签名外观：setContent(String) 仅设置描述文本，不设置签名者名称
        // SignerProperties.IGNORED_ID 表示忽略外观 ID，不关联特定的签名字段 ID
        SignatureFieldAppearance appearance = new SignatureFieldAppearance(SignerProperties.IGNORED_ID);
        appearance.setContent("Signed by iText");
        signerProps.setSignatureAppearance(appearance);
        signer.setSignerProperties(signerProps);

        // 使用私钥创建签名对象，指定摘要算法和安全提供者
        PrivateKeySignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        IExternalDigest digest = new BouncyCastleDigest();

        // 执行分离签名（detached mode），生成 CMS 或 CAdES 格式的签名数据
        signer.signDetached(digest, pks, chain, null, null, null, 0, subfilter);
    }

    /**
     * 签名外观示例 2：同时显示签名者名称和描述文本
     * <p>
     * 演示 {@link SignatureFieldAppearance#setContent(String, String)} 的用法：
     * 第一个参数为签名者名称（此处为空字符串），第二个参数为描述文本。
     * 签名区域会同时渲染名称和描述两行内容。
     */
    public void sign2(String src, String name, String dest, Certificate[] chain, PrivateKey pk, String digestAlgorithm,
            String provider, PdfSigner.CryptoStandard subfilter, String reason, String location)
            throws GeneralSecurityException, IOException {
        PdfReader reader = new PdfReader(src);
        // 使用 StampingProperties 以追加（盖章）模式打开 PDF，不会覆盖原有内容
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties());

        // 构建签名属性：设置签名原因（reason）和签名地点（location）
        SignerProperties signerProps = new SignerProperties()
            .setReason(reason)
            .setLocation(location);

        // 关联到文档中已有的签名字段（字段名需与 PDF 中预定义的字段名一致）
        signerProps.setFieldName(name);

        // 创建签名外观：setContent(name, description) 同时设置签名者名称和描述文本
        // 第一个参数为空字符串表示不显示签名者名称，仅显示描述 "Signed by iText"
        SignatureFieldAppearance appearance = new SignatureFieldAppearance(SignerProperties.IGNORED_ID);
        appearance.setContent("", "Signed by iText9.7.0");
        signerProps.setSignatureAppearance(appearance);
        signer.setSignerProperties(signerProps);

        // 使用私钥创建签名对象，指定摘要算法和安全提供者
        PrivateKeySignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        IExternalDigest digest = new BouncyCastleDigest();

        // 执行分离签名（detached mode），生成 CMS 或 CAdES 格式的签名数据
        signer.signDetached(digest, pks, chain, null, null, null, 0, subfilter);
    }

    /**
     * 签名外观示例 3：显示描述文本 + 图形图像
     * <p>
     * 演示 {@link SignatureFieldAppearance#setContent(String, ImageData)} 的用法：
     * 第一个参数为描述文本，第二个参数为图像数据。
     * 签名区域会同时渲染文字描述和图像（如印章、Logo 等）。
     */
    public void sign3(String src, String name, String dest, Certificate[] chain, PrivateKey pk, String digestAlgorithm,
            String provider, PdfSigner.CryptoStandard subfilter, String reason, String location,
            ImageData image)
            throws GeneralSecurityException, IOException {
        PdfReader reader = new PdfReader(src);
        // 使用 StampingProperties 以追加（盖章）模式打开 PDF，不会覆盖原有内容
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties());

        // 构建签名属性：设置签名原因（reason）和签名地点（location）
        SignerProperties signerProps = new SignerProperties()
                .setReason(reason)
                .setLocation(location);

        // 关联到文档中已有的签名字段（字段名需与 PDF 中预定义的字段名一致）
        signerProps.setFieldName(name);

        // 创建签名外观：setContent(description, image) 同时设置描述文本和图像
        // 签名区域将同时显示文字 "Signed by iText" 和传入的图像
        SignatureFieldAppearance appearance = new SignatureFieldAppearance(SignerProperties.IGNORED_ID);
        appearance.setContent("Signed by iText", image);
        signerProps.setSignatureAppearance(appearance);
        signer.setSignerProperties(signerProps);

        // 使用私钥创建签名对象，指定摘要算法和安全提供者
        PrivateKeySignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        IExternalDigest digest = new BouncyCastleDigest();

        // 执行分离签名（detached mode），生成 CMS 或 CAdES 格式的签名数据
        signer.signDetached(digest, pks, chain, null, null, null, 0, subfilter);
    }

    /**
     * 签名外观示例 4：仅显示图形图像
     * <p>
     * 演示 {@link SignatureFieldAppearance#setContent(ImageData)} 的用法：
     * 只传入图像数据，签名区域仅渲染图像（如电子印章、手写签名图片等），
     * 不显示任何文字描述。这是 {@code setContent} 最简洁的重载形式。
     */
    public void sign4(String src, String name, String dest, Certificate[] chain, PrivateKey pk, String digestAlgorithm,
            String provider, PdfSigner.CryptoStandard subfilter, String reason, String location,
            ImageData image)
            throws GeneralSecurityException, IOException {
        PdfReader reader = new PdfReader(src);
        // 使用 StampingProperties 以追加（盖章）模式打开 PDF，不会覆盖原有内容
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties());

        // 构建签名属性：设置签名原因（reason）和签名地点（location）
        SignerProperties signerProps = new SignerProperties()
            .setReason(reason)
            .setLocation(location);

        // 关联到文档中已有的签名字段（字段名需与 PDF 中预定义的字段名一致）
        signerProps.setFieldName(name);

        // 创建签名外观：setContent(ImageData) 仅设置图像，不显示文字描述
        // 适用于需要展示电子印章或手写签名图片的场景
        SignatureFieldAppearance appearance = new SignatureFieldAppearance(SignerProperties.IGNORED_ID);
        appearance.setContent(image);
        signerProps.setSignatureAppearance(appearance);
        signer.setSignerProperties(signerProps);

        // 使用私钥创建签名对象，指定摘要算法和安全提供者
        PrivateKeySignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        IExternalDigest digest = new BouncyCastleDigest();

        // 执行分离签名（detached mode），生成 CMS 或 CAdES 格式的签名数据
        signer.signDetached(digest, pks, chain, null, null, null, 0, subfilter);
    }

    /**
     * 主方法：加载密钥和证书，依次调用 sign1 ~ sign4 生成四个不同外观的签名 PDF
     */
    public static void main(String[] args) throws IOException, GeneralSecurityException {
        // 创建输出目录（如不存在则自动创建）
        File file = new File(DEST);
        file.mkdirs();

        // 注册 Bouncy Castle 安全提供者，用于支持 PKCS#12 密钥库和数字签名
        BouncyCastleProvider provider = new BouncyCastleProvider();
        Security.addProvider(provider);
        // 从 classpath 加载 PKCS#12 密钥库，并提取私钥和证书链
        KeyStore ks = KeyStore.getInstance("pkcs12", provider.getName());
        ks.load(new FileInputStream(ClasspathUtil.getResourcePath(KEYSTORE)), PASSWORD);
        String alias = ks.aliases().nextElement();
        PrivateKey pk = (PrivateKey) ks.getKey(alias, PASSWORD);
        Certificate[] chain = ks.getCertificateChain(alias);
        // 加载签名区域需要显示的图像
        ImageData image = ImageDataFactory.create(ClasspathUtil.getResourcePath(IMG));

        C2_07_SignatureAppearances app = new C2_07_SignatureAppearances();
        String signatureName = "Signature1";
        String location = "Ghent";

        // 示例 1：仅描述文本
        app.sign1(SRC, signatureName, DEST + RESULT_FILES[0], chain, pk,
                DigestAlgorithms.SHA256, provider.getName(), PdfSigner.CryptoStandard.CMS,
                "Appearance 1", location);

        // 示例 2：名称 + 描述文本
        app.sign2(SRC, signatureName, DEST + RESULT_FILES[1], chain, pk,
                DigestAlgorithms.SHA256, provider.getName(), PdfSigner.CryptoStandard.CMS,
                "Appearance 2", location);

        // 示例 3：描述文本 + 图像
        app.sign3(SRC, signatureName, DEST + RESULT_FILES[2], chain, pk,
                DigestAlgorithms.SHA256, provider.getName(), PdfSigner.CryptoStandard.CMS,
                "Appearance 3", location, image);

        // 示例 4：仅图像
        app.sign4(SRC, signatureName, DEST + RESULT_FILES[3], chain, pk,
                DigestAlgorithms.SHA256, provider.getName(), PdfSigner.CryptoStandard.CMS,
                "Appearance 4", location, image);
    }
}
