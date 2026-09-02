package com.wex.itext.signatures.chapter02;

import com.itextpdf.forms.PdfAcroForm;
import com.itextpdf.forms.fields.PdfFormField;
import com.itextpdf.forms.fields.PdfSignatureFormField;
import com.itextpdf.forms.fields.SignatureFormFieldBuilder;
import com.itextpdf.kernel.colors.ColorConstants;
import com.itextpdf.kernel.crypto.DigestAlgorithms;
import com.itextpdf.kernel.geom.Rectangle;
import com.itextpdf.kernel.pdf.PdfArray;
import com.itextpdf.kernel.pdf.PdfDictionary;
import com.itextpdf.kernel.pdf.PdfDocument;
import com.itextpdf.kernel.pdf.PdfName;
import com.itextpdf.kernel.pdf.PdfNumber;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.PdfWriter;
import com.itextpdf.kernel.pdf.StampingProperties;
import com.itextpdf.kernel.pdf.annot.PdfAnnotation;
import com.itextpdf.kernel.pdf.canvas.PdfCanvas;
import com.itextpdf.kernel.pdf.xobject.PdfFormXObject;
import com.itextpdf.layout.Canvas;
import com.itextpdf.layout.Document;
import com.itextpdf.layout.element.Paragraph;
import com.itextpdf.layout.properties.TextAlignment;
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

public class C2_04_CreateEmptyField {
    /** 签名后 PDF 文件的输出目录 */
    public static final String DEST = "temp/signatures/chapter02/";

    /** Classpath 资源路径：PKCS#12 密钥库（相对于 src/main/resources） */
    public static final String KEYSTORE = "encryption/certificate.p12";
    public static final String SRC = "pdfs/hello.pdf";

    public static final char[] PASSWORD = "testpassphrase".toCharArray();
    /**
     * 签名表单字段的名称
     */
    public static final String SIGNAME = "Signature1";

    /**
     * 输出文件名列表
     */
    public static final String[] RESULT_FILES = new String[]{
            "hello_empty.pdf",
            "hello_empty2.pdf",
            "field_signed.pdf"
    };

    /**
     * 创建一个包含空白签名表单字段的 PDF
     */
    public void createPdf(String filename) throws IOException {
        PdfDocument pdfDoc = new PdfDocument(new PdfWriter(filename));
        Document doc = new Document(pdfDoc);

        doc.add(new Paragraph("Hello World!"));

        // Create a signature form field
        PdfFormField field = new SignatureFormFieldBuilder(pdfDoc, SIGNAME)
                .setWidgetRectangle(new Rectangle(72, 632, 200, 100)).createSignature();
        field.getFirstFormAnnotation().setPage(1);

        // Set the widget properties
        field.getWidgets().get(0).setHighlightMode(PdfAnnotation.HIGHLIGHT_INVERT).setFlags(PdfAnnotation.PRINT);

        PdfDictionary mkDictionary = field.getWidgets().get(0).getAppearanceCharacteristics();
        if (null == mkDictionary) {
            mkDictionary = new PdfDictionary();
        }

        PdfArray black = new PdfArray();
        black.add(new PdfNumber(ColorConstants.BLACK.getColorValue()[0]));
        black.add(new PdfNumber(ColorConstants.BLACK.getColorValue()[1]));
        black.add(new PdfNumber(ColorConstants.BLACK.getColorValue()[2]));
        mkDictionary.put(PdfName.BC, black);

        field.getWidgets().get(0).setAppearanceCharacteristics(mkDictionary);

        PdfAcroForm.getAcroForm(pdfDoc, true).addField(field);

        Rectangle rect = new Rectangle(0, 0, 200, 100);
        PdfFormXObject xObject = new PdfFormXObject(rect);
        PdfCanvas canvas = new PdfCanvas(xObject, pdfDoc);
        canvas
                .setStrokeColor(ColorConstants.BLUE)
                .setFillColor(ColorConstants.LIGHT_GRAY)
                .rectangle(0 + 0.5, 0 + 0.5, 200 - 0.5, 100 - 0.5)
                .fillStroke()
                .setFillColor(ColorConstants.BLUE);
        new Canvas(canvas, rect).showTextAligned("SIGN HERE", 100, 50,
                TextAlignment.CENTER, (float) Math.toRadians(25));

        // Note that Acrobat doesn't show normal appearance in the highlight mode.
        field.getWidgets().get(0).setNormalAppearance(xObject.getPdfObject());

        doc.close();
    }

    /**
     * 向已有的 PDF 文档中添加一个空白签名表单字段
     * <p>
     * 与 {@link #createPdf(String)} 不同，本方法不创建新的 PDF，
     * 而是在现有 PDF 上追加一个签名字段（Form Field）。
     * 添加后的字段可在后续步骤中由 {@link #sign} 方法进行签名。
     * <p>
     * 流程：
     * <ol>
     *   <li>以「读取 + 写入」模式打开已有 PDF（PdfReader + PdfWriter）</li>
     *   <li>使用 {@link SignatureFormFieldBuilder} 构建签名字段并设定其在页面上的位置</li>
     *   <li>设置字段的高亮模式和打印标志</li>
     *   <li>将字段添加到 PDF 的 AcroForm（交互式表单）中</li>
     * </ol>
     *
     * @param src  源 PDF 文件路径（Classpath 资源路径）
     * @param dest 添加签名字段后的输出 PDF 路径
     * @throws IOException 文件读写异常
     */
    public void addField(String src, String dest) throws IOException {
        // 以「读取 + 写入」模式打开 PDF：PdfReader 读取源文件，PdfWriter 写入到新文件
        PdfDocument pdfDoc = new PdfDocument(new PdfReader(src), new PdfWriter(dest));

        // 构建签名表单字段：指定字段名和外观矩形区域（左下角 x=72, y=632, 宽=200, 高=100）
        PdfSignatureFormField field = new SignatureFormFieldBuilder(pdfDoc, SIGNAME)
                .setWidgetRectangle(new Rectangle(72, 632, 200, 100)).createSignature();

        // 设置字段外观（Widget）属性：
        // HIGHLIGHT_OUTLINE —— 鼠标悬停时显示边框轮廓（区别于 HIGHLIGHT_INVERT 反色高亮）
        // PRINT —— 打印时显示该字段
        field.getWidgets().get(0).setHighlightMode(PdfAnnotation.HIGHLIGHT_OUTLINE).setFlags(PdfAnnotation.PRINT);

        // 将签名字段添加到 PDF 的 AcroForm（交互式表单对象）中
        // getAcroForm(pdfDoc, true) 的 true 参数表示：如果文档中没有 AcroForm 则自动创建一个
        PdfAcroForm.getAcroForm(pdfDoc, true).addField(field);

        pdfDoc.close();
    }

    public void sign(String src, String name, String dest, Certificate[] chain, PrivateKey pk, String digestAlgorithm,
                     String provider, PdfSigner.CryptoStandard subfilter, String reason, String location)
            throws GeneralSecurityException, IOException {
        PdfReader reader = new PdfReader(src);
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties());

        SignerProperties signerProperties = new SignerProperties()
                .setReason(reason)
                .setLocation(location)
                .setFieldName(name);
        signer.setSignerProperties(signerProperties);

        IExternalSignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        IExternalDigest digest = new BouncyCastleDigest();

        // Sign the document using the detached mode, CMS or CAdES equivalent.
        signer.signDetached(digest, pks, chain, null, null, null, 0, subfilter);
    }

    public static void main(String[] args) throws IOException, GeneralSecurityException {
        File file = new File(DEST);
        file.mkdirs();

        C2_04_CreateEmptyField app = new C2_04_CreateEmptyField();
//        app.createPdf(DEST + RESULT_FILES[0]);
        app.addField(SRC, DEST + RESULT_FILES[1]);

        BouncyCastleProvider provider = new BouncyCastleProvider();
        Security.addProvider(provider);
        KeyStore ks = KeyStore.getInstance("pkcs12", provider.getName());
        ks.load(new FileInputStream(ClasspathUtil.getResourcePath(KEYSTORE)), PASSWORD);
        String alias = ks.aliases().nextElement();
        PrivateKey pk = (PrivateKey) ks.getKey(alias, PASSWORD);
        Certificate[] chain = ks.getCertificateChain(alias);

//        app.sign(DEST + RESULT_FILES[0], SIGNAME, DEST + RESULT_FILES[2], chain, pk,
//                DigestAlgorithms.SHA256, provider.getName(), PdfSigner.CryptoStandard.CMS,
//                "Test", "Ghent");

        app.sign(DEST + RESULT_FILES[1], SIGNAME, DEST + RESULT_FILES[2], chain, pk,
                DigestAlgorithms.SHA256, provider.getName(), PdfSigner.CryptoStandard.CMS,
                "TestC2041", "CD");
    }
}
