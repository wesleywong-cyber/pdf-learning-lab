package com.wex.itext.signatures.chapter02;

import com.itextpdf.forms.PdfAcroForm;
import com.itextpdf.forms.fields.PdfFormField;
import com.itextpdf.forms.fields.SignatureFormFieldBuilder;
import com.itextpdf.forms.fields.TextFormFieldBuilder;
import com.itextpdf.kernel.crypto.DigestAlgorithms;
import com.itextpdf.kernel.pdf.PdfDocument;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.PdfWriter;
import com.itextpdf.kernel.pdf.StampingProperties;
import com.itextpdf.kernel.pdf.annot.PdfAnnotation;
import com.itextpdf.layout.Document;
import com.itextpdf.layout.element.Cell;
import com.itextpdf.layout.element.Table;
import com.itextpdf.layout.properties.UnitValue;
import com.itextpdf.layout.renderer.CellRenderer;
import com.itextpdf.layout.renderer.DrawContext;
import com.itextpdf.signatures.AccessPermissions;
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
 * 第二章第11节：签名工作流（Signature Workflow）
 *
 * 演示一个完整的多方签名工作流，模拟真实的文档审批场景：
 * 1. Alice 作为文档作者进行认证签名（Certification），声明签名后仅允许填写表单字段
 * 2. Bob 填写审批意见后签署批准签名（Approval）
 * 3. Carol 填写审批意见后签署批准签名
 * 4. Dave 同时完成表单填写和签名（fillOutAndSign），一步到位
 *
 * 核心要点：
 * - certify() 与 sign() 的区别：certify 设置认证级别限制后续修改，sign 仅做批准签名
 * - fillOut() 使用追加模式填写表单，不会破坏已有签名
 * - fillOutAndSign() 在 PdfSigner 的 Document 上直接操作表单，将填写和签名合为一步
 */
public class C2_11_SignatureWorkflow {
    public static final String DEST = "temp/signatures/chapter02/";
    public static final String FORM = "temp/signatures/chapter02/form.pdf";

    public static final String ALICE = "encryption/alice.p12";
    public static final String BOB = "encryption/bob.p12";
    public static final String CAROL = "encryption/carol.p12";
    public static final String DAVE = "encryption/dave.p12";

    public static final char[] PASSWORD = "testpassphrase".toCharArray();

    public static final String[] RESULT_FILES = new String[] {
            "step1_signed_by_alice.pdf", "step2_signed_by_alice_and_filled_out_by_bob.pdf",
            "step3_signed_by_alice_and_bob.pdf", "step4_signed_by_alice_and_bob_filled_out_by_carol.pdf",
            "step5_signed_by_alice_bob_and_carol.pdf", "step6_signed_by_alice_bob_carol_and_dave.pdf"
    };

    /**
     * 签名工作流主方法，按顺序执行以下步骤：
     * Step 1: Alice 认证签名 → Step 2: Bob 填表+签名 → Step 3: Carol 填表+签名 → Step 4: Dave 填表+签名
     */
    public static void main(String[] args) throws IOException, GeneralSecurityException {
        // 确保输出目录存在
        File file = new File(DEST);
        file.mkdirs();

        // 注册 Bouncy Castle 加密提供者
        BouncyCastleProvider provider = new BouncyCastleProvider();
        Security.addProvider(provider);

        C2_11_SignatureWorkflow app = new C2_11_SignatureWorkflow();
        // 创建包含4个签名字段和3个文本字段的审批表单
        app.createForm();

        // === Step 1: Alice 进行认证签名（Certification），权限设为仅允许填写表单字段 ===
        String aliceCertifiedFile = DEST + RESULT_FILES[0];
        app.certify(ALICE, provider.getName(), FORM, "sig1", aliceCertifiedFile);

        // === Step 2: Bob 先填写审批意见，再签署批准签名 ===
        String bobFilledFile = DEST + RESULT_FILES[1];
        String bobSignedFile = DEST + RESULT_FILES[2];
        // 填写文本字段 "approved_bob"，然后 Bob 在 sig2 上签名
        app.fillOut(aliceCertifiedFile, bobFilledFile,
                "approved_bob", "Read and Approved by Bob");
        app.sign(BOB, provider.getName(), bobFilledFile, "sig2",
                bobSignedFile);

        // === Step 3: Carol 先填写审批意见，再签署批准签名 ===
        String carolFilledFile = DEST + RESULT_FILES[3];
        String carolSignedFile = DEST + RESULT_FILES[4];
        app.fillOut(bobSignedFile, carolFilledFile,
                "approved_carol", "Read and Approved by Carol");
        app.sign(CAROL, provider.getName(), carolFilledFile, "sig3",
                carolSignedFile);

        // === Step 4: Dave 同时填写表单并签名（合并操作） ===
        String daveFilledCertifiedFile = DEST + RESULT_FILES[5];
        app.fillOutAndSign(DAVE, provider.getName(), carolSignedFile, "sig4",
                "approved_dave", "Read and Approved by Dave", daveFilledCertifiedFile);
    }

    /**
     * 创建审批表单 PDF，包含交替排列的标签、签名字段和文本字段
     * 表单结构：Alice签名 → Bob文本+签名 → Carol文本+签名 → Dave文本+签名
     */
    public void createForm() throws IOException {
        PdfDocument pdfDoc = new PdfDocument(new PdfWriter(FORM));
        Document doc = new Document(pdfDoc);

        // 创建单列表格，依次放置各签名者的标签、文本字段和签名字段
        Table table = new Table(UnitValue.createPercentArray(1)).useAllAvailableWidth();
        table.addCell("Written by Alice");
        table.addCell(createSignatureFieldCell("sig1"));
        table.addCell("For approval by Bob");
        table.addCell(createTextFieldCell("approved_bob"));
        table.addCell(createSignatureFieldCell("sig2"));
        table.addCell("For approval by Carol");
        table.addCell(createTextFieldCell("approved_carol"));
        table.addCell(createSignatureFieldCell("sig3"));
        table.addCell("For approval by Dave");
        table.addCell(createTextFieldCell("approved_dave"));
        table.addCell(createSignatureFieldCell("sig4"));
        doc.add(table);

        doc.close();
    }

    /**
     * Alice 的认证签名：以 FORM_FIELDS_MODIFICATION 级别签署文档，
     * 声明签名后仅允许填写表单字段（文本字段），不允许其他修改
     */
    public void certify(String keystore, String provider, String src, String name, String dest)
            throws GeneralSecurityException, IOException {
        // 加载 PKCS#12 密钥库，提取私钥和证书链
        KeyStore ks = KeyStore.getInstance("pkcs12", provider);
        ks.load(new FileInputStream(ClasspathUtil.getResourcePath(keystore)), PASSWORD);
        String alias = ks.aliases().nextElement();
        PrivateKey pk = (PrivateKey) ks.getKey(alias, PASSWORD);
        Certificate[] chain = ks.getCertificateChain(alias);

        PdfReader reader = new PdfReader(src);
        // 使用追加模式签名，保留文档原始内容
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties().useAppendMode());

        // 设置认证级别为 FORM_FIELDS_MODIFICATION：签名后仅允许填写/修改表单字段
        SignerProperties signerProperties = new SignerProperties()
                .setFieldName(name)
                .setCertificationLevel(AccessPermissions.FORM_FIELDS_MODIFICATION);
        signer.setSignerProperties(signerProperties);

        // 创建签名对象并执行分离式签名（CMS 格式）
        IExternalSignature pks = new PrivateKeySignature(pk, DigestAlgorithms.SHA256, provider);
        IExternalDigest digest = new BouncyCastleDigest();
        signer.signDetached(digest, pks, chain, null, null, null, 0, PdfSigner.CryptoStandard.CMS);
    }

    /**
     * 填写表单字段（使用追加模式，不破坏已有签名）
     * 由于 Alice 的认证签名允许表单修改，所以后续签名者可以安全地填写文本字段
     */
    public void fillOut(String src, String dest, String name, String value) throws IOException {
        // 以追加模式打开 PDF，新增内容追加到文件末尾，不影响已签名的数据范围
        PdfDocument pdfDoc = new PdfDocument(new PdfReader(src), new PdfWriter(dest),
                new StampingProperties().useAppendMode());

        // 获取 AcroForm 并设置指定字段的值
        PdfAcroForm form = PdfAcroForm.getAcroForm(pdfDoc, true);
        form.getField(name).setValue(value);

        pdfDoc.close();
    }

    /**
     * 批准签名（Approval Signature）：不设置认证级别，仅对文档进行签名
     * Bob 和 Carol 使用此方法，签名后不会改变 Alice 设定的权限限制
     */
    public void sign(String keystore, String provider, String src, String name, String dest)
            throws GeneralSecurityException, IOException {
        // 加载密钥库，提取私钥和证书链
        KeyStore ks = KeyStore.getInstance("pkcs12", provider);
        ks.load(new FileInputStream(ClasspathUtil.getResourcePath(keystore)), PASSWORD);
        String alias = ks.aliases().nextElement();
        PrivateKey pk = (PrivateKey) ks.getKey(alias, PASSWORD);
        Certificate[] chain = ks.getCertificateChain(alias);

        PdfReader reader = new PdfReader(src);
        // 使用追加模式签名，保留之前的所有签名
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties().useAppendMode());
        // 仅设置签名字段名称，不设置认证级别（批准签名）
        signer.setSignerProperties(new SignerProperties().setFieldName(name));

        IExternalSignature pks = new PrivateKeySignature(pk, DigestAlgorithms.SHA256, provider);
        IExternalDigest digest = new BouncyCastleDigest();
        signer.signDetached(digest, pks, chain, null, null, null, 0, PdfSigner.CryptoStandard.CMS);
    }

    /**
     * 填写表单并签名（合并操作）：Dave 使用此方法一步完成表单填写和签名
     * 关键点：通过 signer.getDocument() 获取 PdfSigner 内部的 Document 对象来操作表单，
     * 这样表单填写和签名在同一次追加操作中完成，保证签名的完整性
     */
    public void fillOutAndSign(String keystore, String provider, String src, String name, String fname, String value,
            String dest)
            throws GeneralSecurityException, IOException {
        // 加载密钥库，提取私钥和证书链
        KeyStore ks = KeyStore.getInstance("pkcs12", provider);
        ks.load(new FileInputStream(ClasspathUtil.getResourcePath(keystore)), PASSWORD);
        String alias = ks.aliases().nextElement();
        PrivateKey pk = (PrivateKey) ks.getKey(alias, PASSWORD);
        Certificate[] chain = ks.getCertificateChain(alias);

        PdfReader reader = new PdfReader(src);
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties().useAppendMode());
        signer.setSignerProperties(new SignerProperties().setFieldName(name));

        // 在 PdfSigner 的 Document 上直接填写表单字段，确保填写内容与签名在同一次追加中完成
        PdfAcroForm form = PdfAcroForm.getAcroForm(signer.getDocument(), true);
        form.getField(fname).setValue(value);

        IExternalSignature pks = new PrivateKeySignature(pk, DigestAlgorithms.SHA256, provider);
        IExternalDigest digest = new BouncyCastleDigest();
        signer.signDetached(digest, pks, chain, null, null, null, 0, PdfSigner.CryptoStandard.CMS);
    }

    /** 创建文本表单字段的单元格（用于审批意见填写） */
    protected static Cell createTextFieldCell(String name) {
        Cell cell = new Cell();
        cell.setHeight(20);
        // 设置自定义渲染器，在绘制时创建 PDF 文本输入字段
        cell.setNextRenderer(new TextFieldCellRenderer(cell, name));
        return cell;
    }

    /** 创建签名字段的单元格 */
    protected static Cell createSignatureFieldCell(String name) {
        Cell cell = new Cell();
        cell.setHeight(50);
        // 设置自定义渲染器，在绘制时创建 PDF 签名字段
        cell.setNextRenderer(new SignatureFieldCellRenderer(cell, name));
        return cell;
    }

    /**
     * 文本字段渲染器：在单元格区域内创建 PDF 文本输入字段
     */
    private static class TextFieldCellRenderer extends CellRenderer {
        public String name;

        public TextFieldCellRenderer(Cell modelElement, String name) {
            super(modelElement);
            this.name = name;
        }

        @Override
        public void draw(DrawContext drawContext) {
            super.draw(drawContext);
            // 在单元格占据的区域创建文本输入字段，并添加到 AcroForm
            PdfFormField field = new TextFormFieldBuilder(drawContext.getDocument(), name)
                    .setWidgetRectangle(getOccupiedAreaBBox()).createText();
            PdfAcroForm.getAcroForm(drawContext.getDocument(), true).addField(field);
        }
    }


    /**
     * 签名字段渲染器：在单元格区域内创建 PDF 签名字段
     */
    private static class SignatureFieldCellRenderer extends CellRenderer {
        public String name;

        public SignatureFieldCellRenderer(Cell modelElement, String name) {
            super(modelElement);
            this.name = name;
        }

        @Override
        public void draw(DrawContext drawContext) {
            super.draw(drawContext);
            // 在单元格占据的区域创建签名字段
            PdfFormField field = new SignatureFormFieldBuilder(drawContext.getDocument(), name)
                    .setWidgetRectangle(getOccupiedAreaBBox()).createSignature();
            // 设置高亮模式为反色，设置字段为可打印
            field.getWidgets().get(0).setHighlightMode(PdfAnnotation.HIGHLIGHT_INVERT);
            field.getWidgets().get(0).setFlags(PdfAnnotation.PRINT);
            PdfAcroForm.getAcroForm(drawContext.getDocument(), true).addField(field);
        }
    }
}
