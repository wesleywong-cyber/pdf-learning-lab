package com.wex.itext.signatures.chapter02;

import com.itextpdf.forms.PdfAcroForm;
import com.itextpdf.forms.PdfSigFieldLock;
import com.itextpdf.forms.fields.PdfFormField;
import com.itextpdf.forms.fields.SignatureFormFieldBuilder;
import com.itextpdf.forms.fields.TextFormFieldBuilder;
import com.itextpdf.kernel.crypto.DigestAlgorithms;
import com.itextpdf.kernel.pdf.PdfDocument;
import com.itextpdf.kernel.pdf.PdfName;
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
 * 第二章第12节：字段锁定（Lock Fields）
 *
 * 演示 PDF 签名中的字段锁定机制（Field Lock），这是比认证签名（Certification）更细粒度的权限控制：
 * - 认证签名控制的是整个文档级别的修改权限（DocMDP）
 * - 字段锁定控制的是单个签名字段签署后，哪些表单字段可以被修改（FieldMDP）
 *
 * 本例通过四种锁定策略展示：
 * - sig2 使用 INCLUDE 策略：签名后锁定 sig1、approved_bob、sig2 三个字段，禁止修改
 * - sig3 使用 EXCLUDE 策略：签名后除 approved_dave、sig4 外的所有字段都被锁定
 * - sig4 使用 NO_CHANGES_ALLOWED：签名后锁定整个文档，不允许任何修改
 * - 最后通过 Chuck 的非法篡改演示字段锁定的保护效果
 */
public class C2_12_LockFields {
    public static final String DEST = "./target/signatures/chapter02/";
    public static final String FORM = "./target/signatures/chapter02/form_lock.pdf";

    public static final String ALICE = "./src/test/resources/encryption/alice.p12";
    public static final String BOB = "./src/test/resources/encryption/bob.p12";
    public static final String CAROL = "./src/test/resources/encryption/carol.p12";
    public static final String DAVE = "./src/test/resources/encryption/dave.p12";

    public static final char[] PASSWORD = "testpassphrase".toCharArray();

    public static final String[] RESULT_FILES = new String[] {
            "step_1_signed_by_alice.pdf", "step_2_signed_by_alice_and_bob.pdf",
            "step_3_signed_by_alice_bob_and_carol.pdf", "step_4_signed_by_alice_bob_carol_and_dave.pdf",
            "step_5_signed_by_alice_and_bob_broken_by_chuck.pdf", "step_6_signed_by_dave_broken_by_chuck.pdf"
    };

    /**
     * 字段锁定工作流主方法，按顺序执行以下步骤：
     * Step 1: Alice 认证签名 → Step 2-4: Bob/Carol/Dave 依次填表+签名
     * Step 5-6: Chuck 尝试非法篡改，演示字段锁定的保护效果
     */
    public static void main(String[] args) throws IOException, GeneralSecurityException {
        // 确保输出目录存在
        File file = new File(DEST);
        file.mkdirs();

        // 注册 Bouncy Castle 加密提供者
        BouncyCastleProvider provider = new BouncyCastleProvider();
        Security.addProvider(provider);

        C2_12_LockFields app = new C2_12_LockFields();
        // 创建包含4个签名字段和3个文本字段的表单（每个签名字段配置了不同的锁定策略）
        app.createForm();

        // === Step 1: Alice 认证签名（FORM_FIELDS_MODIFICATION，允许后续填写表单） ===
        app.certify(ALICE, provider.getName(), FORM, "sig1", DEST + RESULT_FILES[0]);

        // === Step 2-4: Bob/Carol/Dave 依次填写审批意见并签名 ===
        // 每人签名后，其签名字段的 FieldMDP 锁定策略生效，保护指定字段
        app.fillOutAndSign(BOB, provider.getName(), DEST + RESULT_FILES[0], "sig2", "approved_bob",
                "Read and Approved by Bob", DEST + RESULT_FILES[1]);
        app.fillOutAndSign(CAROL, provider.getName(), DEST + RESULT_FILES[1], "sig3", "approved_carol",
                "Read and Approved by Carol", DEST + RESULT_FILES[2]);
        app.fillOutAndSign(DAVE, provider.getName(), DEST + RESULT_FILES[2], "sig4", "approved_dave",
                "Read and Approved by Dave", DEST + RESULT_FILES[3]);

        // === Step 5-6: Chuck 尝试非法篡改（演示字段锁定的保护效果） ===
        // 篡改 Bob 已签名的文档中 Bob 的审批字段 → 会被 sig2 的 INCLUDE 锁定策略阻止
        app.fillOut(DEST + RESULT_FILES[1], DEST + RESULT_FILES[4],
                "approved_bob", "Changed by Chuck");
        // 篡改 Dave 已签名的文档中 Carol 的审批字段 → 会被 sig4 的 NO_CHANGES_ALLOWED 阻止
        app.fillOut(DEST + RESULT_FILES[3], DEST + RESULT_FILES[5],
                "approved_carol", "Changed by Chuck");
    }

    /**
     * 创建表单 PDF，包含4个签名字段和3个文本字段
     * 核心亮点：每个签名字段配置了不同的 PdfSigFieldLock 锁定策略
     */
    public void createForm() throws IOException {
        PdfDocument pdfDoc = new PdfDocument(new PdfWriter(FORM));
        Document doc = new Document(pdfDoc);

        Table table = new Table(UnitValue.createPercentArray(1)).useAllAvailableWidth();
        table.addCell("Written by Alice");
        // Alice 的签名字段不设置字段锁定（由认证签名的 DocMDP 控制文档级权限）
        table.addCell(createSignatureFieldCell("sig1", null));
        table.addCell("For approval by Bob");
        table.addCell(createTextFieldCell("approved_bob"));

        // Bob 的签名字段：INCLUDE 策略 —— 签名后锁定 sig1、approved_bob、sig2，禁止修改
        // 含义：只有列出的字段被锁定，其他字段仍可修改
        PdfSigFieldLock lock = new PdfSigFieldLock()
                .setFieldLock(PdfSigFieldLock.LockAction.INCLUDE, "sig1", "approved_bob", "sig2");
        table.addCell(createSignatureFieldCell("sig2", lock));
        table.addCell("For approval by Carol");
        table.addCell(createTextFieldCell("approved_carol"));

        // Carol 的签名字段：EXCLUDE 策略 —— 签名后除 approved_dave、sig4 外的所有字段都被锁定
        // 含义：列出的字段是唯一不被锁定的，其余全部锁定
        lock = new PdfSigFieldLock().setFieldLock(PdfSigFieldLock.LockAction.EXCLUDE, "approved_dave", "sig4");
        table.addCell(createSignatureFieldCell("sig3", lock));
        table.addCell("For approval by Dave");
        table.addCell(createTextFieldCell("approved_dave"));

        // Dave 的签名字段：NO_CHANGES_ALLOWED —— 签名后整个文档不允许任何修改
        lock = new PdfSigFieldLock().setDocumentPermissions(PdfSigFieldLock.LockPermissions.NO_CHANGES_ALLOWED);
        table.addCell(createSignatureFieldCell("sig4", lock));
        doc.add(table);

        doc.close();
    }

    /**
     * Alice 的认证签名：以 FORM_FIELDS_MODIFICATION 级别签署文档，
     * 并将签名字段设为只读，防止后续被篡改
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

        // 设置认证级别为 FORM_FIELDS_MODIFICATION：签名后仅允许填写表单字段
        SignerProperties signerProperties = new SignerProperties()
                .setFieldName(name)
                .setCertificationLevel(AccessPermissions.FORM_FIELDS_MODIFICATION);
        signer.setSignerProperties(signerProperties);

        // 将 Alice 的签名字段设为只读，防止后续被其他人修改
        PdfAcroForm form = PdfAcroForm.getAcroForm(signer.getDocument(), true);
        form.getField(name).setReadOnly(true);

        // 创建签名对象并执行分离式签名（CMS 格式）
        PrivateKeySignature pks = new PrivateKeySignature(pk, DigestAlgorithms.SHA256, provider);
        IExternalDigest digest = new BouncyCastleDigest();
        signer.signDetached(digest, pks, chain, null, null, null,
                0, PdfSigner.CryptoStandard.CMS);
    }

    /**
     * 填写表单并签名（合并操作）：Bob/Carol/Dave 使用此方法
     * 签名后，签名字段上配置的 PdfSigFieldLock 锁定策略自动生效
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
        // 使用追加模式签名，保留之前的所有签名
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties().useAppendMode());
        // 仅设置签名字段名称（批准签名，不设置认证级别）
        signer.setSignerProperties(new SignerProperties().setFieldName(name));

        // 在 PdfSigner 的 Document 上填写表单字段，确保填写和签名在同一次追加中完成
        PdfAcroForm form = PdfAcroForm.getAcroForm(signer.getDocument(), true);
        form.getField(fname).setValue(value);

        PrivateKeySignature pks = new PrivateKeySignature(pk, DigestAlgorithms.SHA256, provider);
        IExternalDigest digest = new BouncyCastleDigest();
        signer.signDetached(digest, pks, chain, null, null, null,
                0, PdfSigner.CryptoStandard.CMS);
    }

    /**
     * 填写表单字段（使用追加模式，不破坏已有签名）
     * 本方法同时用于演示 Chuck 的非法篡改场景
     */
    public void fillOut(String src, String dest, String name, String value) throws IOException {
        // 以追加模式打开 PDF，新增内容追加到文件末尾
        PdfDocument pdfDoc = new PdfDocument(new PdfReader(src), new PdfWriter(dest),
                new StampingProperties().useAppendMode());

        PdfAcroForm form = PdfAcroForm.getAcroForm(pdfDoc, true);
        form.getField(name).setValue(value);

        pdfDoc.close();
    }

    /**
     * 批准签名（Approval Signature）：不设置认证级别，仅对文档进行签名
     * 注意：本方法在本例中未被 main 调用，但保留作为通用签名方法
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
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties().useAppendMode());
        signer.setSignerProperties(new SignerProperties().setFieldName(name));

        PrivateKeySignature pks = new PrivateKeySignature(pk, DigestAlgorithms.SHA256, provider);
        IExternalDigest digest = new BouncyCastleDigest();
        signer.signDetached(digest, pks, chain, null, null, null,
                0, PdfSigner.CryptoStandard.CMS);
    }

    /** 创建文本表单字段的单元格（用于审批意见填写） */
    protected static Cell createTextFieldCell(String name) {
        Cell cell = new Cell();
        cell.setHeight(20);
        cell.setNextRenderer(new TextFieldCellRenderer(cell, name));
        return cell;
    }

    /**
     * 创建带字段锁定策略的签名字段单元格
     *
     * @param name 签名字段名称
     * @param lock 字段锁定策略（PdfSigFieldLock），为 null 时不设置锁定
     */
    protected static Cell createSignatureFieldCell(String name, PdfSigFieldLock lock) {
        Cell cell = new Cell();
        cell.setHeight(50);
        cell.setNextRenderer(new SignatureFieldCellRenderer(cell, name, lock));
        return cell;
    }
    /** 文本字段渲染器：在单元格区域内创建 PDF 文本输入字段 */
    private static class TextFieldCellRenderer extends CellRenderer {
        public String name;

        public TextFieldCellRenderer(Cell modelElement, String name) {
            super(modelElement);
            this.name = name;
        }

        @Override
        public void draw(DrawContext drawContext) {
            super.draw(drawContext);
            PdfFormField field = new TextFormFieldBuilder(drawContext.getDocument(), name)
                    .setWidgetRectangle(getOccupiedAreaBBox()).createText();
            PdfAcroForm.getAcroForm(drawContext.getDocument(), true).addField(field);
        }
    }


    /**
     * 签名字段渲染器：在单元格区域内创建带锁定策略的 PDF 签名字段
     * 核心原理：如果配置了 PdfSigFieldLock，通过 field.put(PdfName.Lock, ...) 将锁定策略
     * 写入签名字段的字典中，签名后 PDF 阅读器会根据此策略自动锁定指定字段
     */
    private static class SignatureFieldCellRenderer extends CellRenderer {
        public String name;
        public PdfSigFieldLock lock;

        public SignatureFieldCellRenderer(Cell modelElement, String name, PdfSigFieldLock lock) {
            super(modelElement);
            this.name = name;
            this.lock = lock;
        }

        @Override
        public void draw(DrawContext drawContext) {
            super.draw(drawContext);
            PdfFormField field = new SignatureFormFieldBuilder(drawContext.getDocument(), name)
                    .setWidgetRectangle(getOccupiedAreaBBox()).createSignature();
            // 如果配置了字段锁定策略，将其写入签名字段字典
            if (lock != null) {
                field.put(PdfName.Lock, lock.makeIndirect(drawContext.getDocument()).getPdfObject());
            }

            field.getWidgets().get(0).setFlag(PdfAnnotation.PRINT);
            field.getWidgets().get(0).setHighlightMode(PdfAnnotation.HIGHLIGHT_INVERT);
            PdfAcroForm.getAcroForm(drawContext.getDocument(), true).addField(field);
        }
    }
}
