package com.wex.itext.signatures.chapter02;

import com.itextpdf.kernel.colors.ColorConstants;
import com.itextpdf.kernel.crypto.DigestAlgorithms;
import com.itextpdf.kernel.geom.Rectangle;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.StampingProperties;
import com.itextpdf.kernel.pdf.canvas.PdfCanvas;
import com.itextpdf.kernel.pdf.xobject.PdfFormXObject;
import com.itextpdf.layout.Canvas;
import com.itextpdf.layout.element.Paragraph;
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

/**
 * 第二章第5节：自定义签名外观（Custom Appearance）
 *
 * 演示如何自定义 PDF 签名的视觉外观，通过分别设置背景层（Background Layer）和前景层（Foreground Layer）
 * 来完全控制签名字段的渲染效果：
 * - 背景层：使用 PdfCanvas 绘制浅灰色矩形作为底色
 * - 前景层：使用 layout 层的 Canvas 添加自定义文本内容
 *
 * 核心概念：
 * - 签名外观由两个 PdfFormXObject 层组成，分别对应签名字典中的 /AP 背景层和前景层
 * - 背景层用 PdfCanvas（底层绘图 API）绘制，前景层用 Canvas（高层布局 API）绘制
 * - 签名字段名称必须与 PDF 文档中已存在的签名字段名称匹配
 */
public class C2_05_CustomAppearance {
    /** 签名后 PDF 文件的输出目录 */
    public static final String DEST = "temp/signatures/chapter02/";

    /** Classpath 资源路径：PKCS#12 密钥库（相对于 src/main/resources） */
    public static final String KEYSTORE = "encryption/certificate.p12";
    /** 源 PDF 文件的路径（相对于 src/main/resources） */
    public static final String SRC = "pdfs/hello_to_sign.pdf";

    public static final char[] PASSWORD = "testpassphrase".toCharArray();

    public static final String[] RESULT_FILES = new String[] {
            "signature_custom.pdf"
    };

    /**
     * 对 PDF 文档进行签名，并自定义签名外观的背景层和前景层
     *
     * @param src            源 PDF 文件路径
     * @param name           签名字段名称（必须与文档中已有的签名字段名称匹配）
     * @param dest           签名后的输出文件路径
     * @param chain          证书链
     * @param pk             私钥
     * @param digestAlgorithm 摘要算法（如 SHA256）
     * @param provider       加密安全提供者名称
     * @param subfilter      签名格式标准（CMS 或 CAdES）
     * @param reason         签名原因
     * @param location       签名地点
     */
    public void sign(String src, String name, String dest, Certificate[] chain, PrivateKey pk, String digestAlgorithm,
            String provider,
            PdfSigner.CryptoStandard subfilter,
            String reason, String location)
            throws GeneralSecurityException, IOException {
        PdfReader reader = new PdfReader(src);
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties());

        // 设置签名字段名称，必须与文档中已存在的签名字段名称匹配
        signer.setSignerProperties(new SignerProperties().setFieldName(name));

        // 设置签名原因和位置信息（会显示在签名外观中）
        signer.getSignerProperties()
                .setReason(reason)
                .setLocation(location);

        // 获取签名字段的 widget 矩形区域，用于确定签名外观的尺寸
        Rectangle widget = signer.getSignatureField().getFirstFormAnnotation().getWidget().getRectangle().toRectangle();
        Rectangle signatureRect = new Rectangle(0, 0, widget.getWidth(),
                widget.getHeight());

        // === 背景层：使用 PdfCanvas（底层绘图 API）绘制浅灰色矩形底色 ===
        PdfFormXObject backgroundLayer = new PdfFormXObject(
                new Rectangle(signatureRect));
        PdfCanvas canvas = new PdfCanvas(backgroundLayer, signer.getDocument());
        canvas.setFillColor(ColorConstants.LIGHT_GRAY);
        canvas.rectangle(new Rectangle(signatureRect));
        canvas.fill();

        // === 前景层：使用 Canvas（高层布局 API）添加自定义文本 ===
        PdfFormXObject foregroundLayer = new PdfFormXObject(signatureRect);
        new Canvas(foregroundLayer, signer.getDocument()).add(
                new Paragraph("This document was signed by Bruno Specimen."));

        // 将背景层和前景层设置到签名字段上
        signer.getSignatureField().setBackgroundLayer(backgroundLayer)
                .setSignatureAppearanceLayer(foregroundLayer);

        // 使用私钥创建签名对象，指定摘要算法和安全提供者
        IExternalSignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        // 创建 Bouncy Castle 摘要器，用于计算文档的数据摘要
        IExternalDigest digest = new BouncyCastleDigest();

        // 执行分离式签名（detached），生成 CMS 格式的签名数据嵌入 PDF
        signer.signDetached(digest, pks, chain, null, null, null, 0, subfilter);
    }

    public static void main(String[] args) throws IOException, GeneralSecurityException {
        // 确保输出目录存在
        File file = new File(DEST);
        file.mkdirs();

        // 注册 Bouncy Castle 加密提供者
        BouncyCastleProvider provider = new BouncyCastleProvider();
        Security.addProvider(provider);
        // 加载 PKCS#12 格式的密钥库
        KeyStore ks = KeyStore.getInstance("pkcs12", provider.getName());
        ks.load(new FileInputStream(ClasspathUtil.getResourcePath(KEYSTORE)), PASSWORD);
        // 获取密钥库中的第一个别名
        String alias = ks.aliases().nextElement();
        // 从密钥库中提取私钥和证书链
        PrivateKey pk = (PrivateKey) ks.getKey(alias, PASSWORD);
        Certificate[] chain = ks.getCertificateChain(alias);

        // 对 hello_to_sign.pdf 进行签名，签名字段名为 "Signature1"，使用自定义外观
        new C2_05_CustomAppearance().sign(SRC, "Signature1", DEST + RESULT_FILES[0], chain, pk,
                DigestAlgorithms.SHA256, provider.getName(), PdfSigner.CryptoStandard.CMS,
                "Custom appearance example C205", "Wesley");
    }
}
