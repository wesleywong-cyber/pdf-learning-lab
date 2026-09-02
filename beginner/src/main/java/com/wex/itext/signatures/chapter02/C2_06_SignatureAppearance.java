package com.wex.itext.signatures.chapter02;

import com.itextpdf.forms.form.element.SignatureFieldAppearance;
import com.itextpdf.io.font.PdfEncodings;
import com.itextpdf.io.font.constants.StandardFonts;
import com.itextpdf.io.image.ImageData;
import com.itextpdf.io.image.ImageDataFactory;
import com.itextpdf.kernel.crypto.DigestAlgorithms;
import com.itextpdf.kernel.font.PdfFontFactory;
import com.itextpdf.kernel.font.PdfFontFactory.EmbeddingStrategy;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.StampingProperties;
import com.itextpdf.kernel.pdf.xobject.PdfImageXObject;
import com.itextpdf.layout.element.Div;
import com.itextpdf.layout.element.Paragraph;
import com.itextpdf.layout.element.Text;
import com.itextpdf.layout.properties.BackgroundImage;
import com.itextpdf.layout.properties.BackgroundPosition;
import com.itextpdf.layout.properties.BackgroundRepeat;
import com.itextpdf.layout.properties.BackgroundSize;
import com.itextpdf.layout.properties.BaseDirection;
import com.itextpdf.layout.properties.TextAlignment;
import com.itextpdf.layout.properties.UnitValue;
import com.itextpdf.signatures.BouncyCastleDigest;
import com.itextpdf.signatures.IExternalDigest;
import com.itextpdf.signatures.IExternalSignature;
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

public class C2_06_SignatureAppearance {
    /** 签名后 PDF 文件的输出目录 */
    public static final String DEST = "temp/signatures/chapter02/";

    /** Classpath 资源路径：PKCS#12 密钥库（相对于 src/main/resources） */
    public static final String KEYSTORE = "encryption/certificate.p12";
    /** 源 PDF 文件的路径（相对于 src/main/resources） */
    public static final String SRC = "pdfs/hello_to_sign.pdf";
    public static final String IMG = "img/1t3xt.gif";

    public static final char[] PASSWORD = "testpassphrase".toCharArray();

    public static final String[] RESULT_FILES = new String[] {
            "signature_appearance1.pdf",
            "signature_appearance2.pdf",
            "signature_appearance3.pdf",
            "signature_appearance4.pdf"
    };

    /**
     * 签名外观示例 1：自定义文本 + 标准字体（Times Roman）
     * <p>
     * 演示如何通过 {@link SignatureFieldAppearance} 设置签名区域的自定义文本和字体。
     * 这是最简单的签名外观定制方式。
     */
    public void sign1(String src, String name, String dest, Certificate[] chain, PrivateKey pk, String digestAlgorithm,
            String provider, PdfSigner.CryptoStandard subfilter, String reason, String location)
            throws GeneralSecurityException, IOException {
        PdfReader reader = new PdfReader(src);
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties());

        // 构建签名属性：设置签名原因、地点，并关联到文档中已有的签名字段
        SignerProperties signerProps = new SignerProperties()
            .setReason(reason)
            .setLocation(location);
        signerProps.setFieldName(name);

        // 创建签名外观：设置自定义文本内容和字体
        // SignerProperties.IGNORED_ID 表示忽略外观 ID（不关联特定的签名字段 ID）
        SignatureFieldAppearance appearance = new SignatureFieldAppearance(SignerProperties.IGNORED_ID);
        appearance.setContent("This document was signed by Bruno Specimen");
        appearance.setFont(PdfFontFactory.createFont(StandardFonts.TIMES_ROMAN));
        signerProps.setSignatureAppearance(appearance);
        signer.setSignerProperties(signerProps);

        IExternalSignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        IExternalDigest digest = new BouncyCastleDigest();

        signer.signDetached(digest, pks, chain, null, null, null, 0, subfilter);
    }

    /**
     * 签名外观示例 2：自定义文本 + 自定义阿拉伯字体 + 从右到左书写方向
     * <p>
     * 演示如何处理复杂文本排版场景：
     * <ul>
     *   <li>加载外部 TTF 字体文件（Noto Naskh Arabic）</li>
     *   <li>使用 {@code IDENTITY_H} 编码支持 Unicode 字符</li>
     *   <li>设置从右到左（RTL）的书写方向，适配阿拉伯语等文字</li>
     *   <li>通过 {@link Div} + {@link Paragraph} 构建富文本布局</li>
     * </ul>
     */
    public void sign2(String src, String name, String dest, Certificate[] chain, PrivateKey pk, String digestAlgorithm,
            String provider, PdfSigner.CryptoStandard subfilter, String reason, String location)
            throws GeneralSecurityException, IOException {
        PdfReader reader = new PdfReader(src);
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties());

        SignerProperties signerProps = new SignerProperties()
                .setReason(reason)
                .setLocation(location)
                .setFieldName(name);

//        // 构建阿拉伯语文本（لورانس العرب），并设置自定义字体和书写方向
//        Text text = new Text("\u0644\u0648\u0631\u0627\u0646\u0633 \u0627\u0644\u0639\u0631\u0628");
//        text.setFont(PdfFontFactory.createFont(ClasspathUtil.getResourcePath("font/NotoNaskhArabic-Regular.ttf"),
//                PdfEncodings.IDENTITY_H, EmbeddingStrategy.PREFER_EMBEDDED));
        Text text = new Text("PDF数字签名测试");
        // 加载外部 TTF 字体：IDENTITY_H 编码支持 Unicode，PREFER_EMBEDDED 优先将字体嵌入 PDF
        text.setFont(PdfFontFactory.createFont(ClasspathUtil.getResourcePath("font/GB2312.ttf"),
                PdfEncodings.IDENTITY_H, EmbeddingStrategy.PREFER_EMBEDDED));
        // 设置从右到左（RTL）书写方向，适配阿拉伯语等从右向左书写的文字
        text.setBaseDirection(BaseDirection.RIGHT_TO_LEFT);
        // 使用 Div + Paragraph 构建富文本布局，并设置右对齐
        SignatureFieldAppearance appearance = new SignatureFieldAppearance(SignerProperties.IGNORED_ID);
        appearance.setContent(new Div().add(new Paragraph(text).setTextAlignment(TextAlignment.RIGHT)));
        signerProps.setSignatureAppearance(appearance);
        signer.setSignerProperties(signerProps);

        PrivateKeySignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        IExternalDigest digest = new BouncyCastleDigest();
        signer.signDetached(digest, pks, chain, null, null, null, 0, subfilter);
    }

    /**
     * 签名外观示例 3：自定义文本 + 背景图片（原始尺寸）
     * <p>
     * 演示如何在签名区域添加背景图片，并保持图片的原始像素尺寸。
     * 适用于需要在签名区域显示印章、Logo 等场景。
     */
    public void sign3(String src, String name, String dest, Certificate[] chain, PrivateKey pk, String digestAlgorithm,
            String provider, PdfSigner.CryptoStandard subfilter, String reason, String location)
            throws GeneralSecurityException, IOException {
        PdfReader reader = new PdfReader(src);
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties());

        SignerProperties signerProps = new SignerProperties()
                .setReason(reason)
                .setLocation(location)
                .setFieldName(name);

        // 加载背景图片并设置为原始像素尺寸
        ImageData imageData = ImageDataFactory.create(ClasspathUtil.getResourcePath(IMG));
        SignatureFieldAppearance appearance = new SignatureFieldAppearance(SignerProperties.IGNORED_ID);
        appearance.setContent("This document was signed by Bruno Specimen");
        // 设置背景尺寸为图片的原始宽高（单位：PDF 点）
        BackgroundSize size = new BackgroundSize();
        size.setBackgroundSizeToValues(UnitValue.createPointValue(imageData.getWidth()),
                UnitValue.createPointValue(imageData.getHeight()));
        // 设置背景位置为水平 + 垂直居中
        BackgroundPosition backgroundPosition = new BackgroundPosition();
        backgroundPosition.setPositionX(BackgroundPosition.PositionX.CENTER)
                .setPositionY(BackgroundPosition.PositionY.CENTER);
        // 构建背景图片：不重复、居中、原始尺寸
        appearance.setBackgroundImage(new BackgroundImage.Builder()
                .setImage(new PdfImageXObject(imageData))
                .setBackgroundRepeat(new BackgroundRepeat(BackgroundRepeat.BackgroundRepeatValue.NO_REPEAT))
                .setBackgroundPosition(backgroundPosition)
                .setBackgroundSize(size).build());
        signerProps.setSignatureAppearance(appearance);
        signer.setSignerProperties(signerProps);

        PrivateKeySignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        IExternalDigest digest = new BouncyCastleDigest();
        signer.signDetached(digest, pks, chain, null, null, null, 0, subfilter);
    }

    /**
     * 签名外观示例 4：自定义文本 + 背景图片（自适应缩放）
     * <p>
     * 与 sign3 类似，但背景图片使用 {@code contain} 缩放模式，
     * 即图片会自动缩放以适应签名区域的大小（保持宽高比），
     * 而不是保持原始像素尺寸。
     */
    public void sign4(String src, String name, String dest, Certificate[] chain, PrivateKey pk, String digestAlgorithm,
            String provider, PdfSigner.CryptoStandard subfilter, String reason, String location)
            throws GeneralSecurityException, IOException {
        PdfReader reader = new PdfReader(src);
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties());

        SignerProperties signerProps = new SignerProperties()
                .setReason(reason)
                .setLocation(location)
                .setFieldName(name);

        // 设置背景图片为自适应缩放模式（contain）
        SignatureFieldAppearance appearance = new SignatureFieldAppearance(SignerProperties.IGNORED_ID);
        appearance.setContent("This document was signed by Bruno Specimen");
        // contain 模式：图片等比缩放，确保完整显示在签名区域内
        BackgroundSize backgroundSize = new BackgroundSize();
        backgroundSize.setBackgroundSizeToContain();
        // 设置背景位置为水平 + 垂直居中
        BackgroundPosition backgroundPosition = new BackgroundPosition();
        backgroundPosition.setPositionX(BackgroundPosition.PositionX.CENTER)
                .setPositionY(BackgroundPosition.PositionY.CENTER);
        // 构建背景图片：不重复、居中、自适应缩放
        appearance.setBackgroundImage(new BackgroundImage.Builder()
                .setImage(new PdfImageXObject(ImageDataFactory.create(ClasspathUtil.getResourcePath(IMG))))
                .setBackgroundRepeat(new BackgroundRepeat(BackgroundRepeat.BackgroundRepeatValue.NO_REPEAT))
                .setBackgroundPosition(backgroundPosition).setBackgroundSize(backgroundSize).build());
        signerProps.setSignatureAppearance(appearance);
        signer.setSignerProperties(signerProps);

        PrivateKeySignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        IExternalDigest digest = new BouncyCastleDigest();
        signer.signDetached(digest, pks, chain, null, null, null, 0, subfilter);
    }

    public static void main(String[] args) throws IOException, GeneralSecurityException {
        File file = new File(DEST);
        file.mkdirs();

        BouncyCastleProvider provider = new BouncyCastleProvider();
        Security.addProvider(provider);
        KeyStore ks = KeyStore.getInstance("pkcs12", provider.getName());
        ks.load(new FileInputStream(ClasspathUtil.getResourcePath(KEYSTORE)), PASSWORD);
        String alias = ks.aliases().nextElement();
        PrivateKey pk = (PrivateKey) ks.getKey(alias, PASSWORD);
        Certificate[] chain = ks.getCertificateChain(alias);

        C2_06_SignatureAppearance app = new C2_06_SignatureAppearance();
        String signatureName = "Signature1";
        String signatureReason = "Custom appearance example";
        String location = "Ghent";
        app.sign1(SRC, signatureName, DEST + RESULT_FILES[0], chain, pk,
                DigestAlgorithms.SHA256, provider.getName(), PdfSigner.CryptoStandard.CMS,
                signatureReason, location);

        app.sign2(SRC, signatureName, DEST + RESULT_FILES[1], chain, pk,
                DigestAlgorithms.SHA256, provider.getName(), PdfSigner.CryptoStandard.CMS,
                signatureReason, location);

//        app.sign3(SRC, signatureName, DEST + RESULT_FILES[2], chain, pk,
//                DigestAlgorithms.SHA256, provider.getName(), PdfSigner.CryptoStandard.CMS,
//                signatureReason, location);
//
//        app.sign4(SRC, signatureName, DEST + RESULT_FILES[3], chain, pk,
//                DigestAlgorithms.SHA256, provider.getName(), PdfSigner.CryptoStandard.CMS,
//                signatureReason, location);
    }
}
