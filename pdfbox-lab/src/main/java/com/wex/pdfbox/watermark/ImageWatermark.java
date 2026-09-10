package com.wex.pdfbox.watermark;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.graphics.image.PDImageXObject;
import org.apache.pdfbox.pdmodel.graphics.state.PDExtendedGraphicsState;

import java.io.File;
import java.io.IOException;

/**
 * PDFBox 图片水印示例
 *
 * <p>演示如何使用 PDFBox 在已有 PDF 文档上添加图片水印（Logo、印章等），涵盖：</p>
 * <ul>
 *   <li>角落 Logo 水印 — 在页面指定角落放置公司 Logo（常见于企业文档）</li>
 *   <li>居中印章水印 — 在页面中心放置旋转的印章图片（如"已审核"、"作废"章）</li>
 *   <li>全页平铺图片水印 — 将小图片按网格重复铺满整个页面</li>
 * </ul>
 *
 * <h3>核心原理</h3>
 * <p>与文字水印类似，图片水印也是通过 {@link PDPageContentStream} 在追加模式下绘制。
 * 关键区别在于使用 {@link PDImageXObject} 加载图片，并通过 {@code drawImage()} 方法
 * 指定绘制位置和尺寸。</p>
 *
 * <h3>关键技术点</h3>
 * <ul>
 *   <li><b>图片加载</b>：{@link PDImageXObject#createFromFileByExtension(File, PDDocument)}
 *       自动根据文件扩展名识别格式（PNG、JPEG、BMP 等）</li>
 *   <li><b>尺寸控制</b>：{@code drawImage()} 的最后两个参数控制图片绘制的宽度和高度（pt），
 *       可以按比例缩放原始图片</li>
 *   <li><b>透明度</b>：通过 {@link PDExtendedGraphicsState} 设置 alpha 值，
 *       使水印半透明，不影响底层内容的可读性</li>
 *   <li><b>位置计算</b>：PDF 坐标系原点在左下角，需要结合页面尺寸和图片尺寸计算目标位置</li>
 * </ul>
 *
 * <h3>使用方法</h3>
 * <p>修改 {@link #INPUT_PDF} 和 {@link #WATERMARK_IMAGE} 为本地文件路径后直接运行 main 方法。</p>
 */
public class ImageWatermark {

    /** 输入 PDF 文件路径（本地绝对路径，按需修改） */
    public static final String INPUT_PDF = "F:/Projects/pdf-learning-lab/beginner/src/main/resources/pdfs/hello.pdf";

    /** 水印图片路径（本地绝对路径，按需修改，支持 PNG/JPEG/BMP） */
    public static final String WATERMARK_IMAGE = "F:/Projects/pdf-learning-lab/beginner/src/main/resources/img/1t3xt.gif";

    /** 输出目录 */
    public static final String OUTPUT_DIR = "F:/Projects/pdf-learning-lab/pdfbox-lab/temp/watermark/";

    public static void main(String[] args) throws IOException {
        // 确保输出目录存在
        new File(OUTPUT_DIR).mkdirs();

        // === 示例 1：右下角 Logo 水印（不透明，固定位置）===
        addCornerLogoWatermark(INPUT_PDF, WATERMARK_IMAGE,
                OUTPUT_DIR + "image_corner_logo.pdf",
                CornerPosition.BOTTOM_RIGHT, 80, 80, 1.0f);

        // === 示例 2：居中印章水印（半透明，旋转 30°）===
        addCenterStampWatermark(INPUT_PDF, WATERMARK_IMAGE,
                OUTPUT_DIR + "image_center_stamp.pdf",
                150, 150, 30, 0.4f);

        // === 示例 3：全页平铺图片水印（小图标重复铺满）===
        addTiledImageWatermark(INPUT_PDF, WATERMARK_IMAGE,
                OUTPUT_DIR + "image_tiled_watermark.pdf",
                60, 60, 0.15f);
    }

    /**
     * 水印放置的角落位置
     */
    public enum CornerPosition {
        /** 左上角 */
        TOP_LEFT,
        /** 右上角 */
        TOP_RIGHT,
        /** 左下角 */
        BOTTOM_LEFT,
        /** 右下角 */
        BOTTOM_RIGHT
    }

    /**
     * 在 PDF 每页的指定角落添加 Logo 水印
     *
     * <p>适用于企业文档中添加公司 Logo，或给文档添加标识水印。</p>
     *
     * @param inputPath    输入 PDF 文件路径
     * @param imagePath    水印图片文件路径（支持 PNG/JPEG/BMP/GIF）
     * @param outputPath   输出 PDF 文件路径
     * @param position     角落位置枚举值
     * @param width        图片绘制宽度（pt），高度按原图比例自动计算
     * @param height       图片绘制高度（pt）
     * @param alpha        透明度（0.0~1.0），1.0 为完全不透明
     */
    public static void addCornerLogoWatermark(String inputPath, String imagePath, String outputPath,
            CornerPosition position, float width, float height, float alpha) throws IOException {
        try (PDDocument document = Loader.loadPDF(new File(inputPath))) {
            // 加载水印图片（自动根据文件扩展名识别格式）
            PDImageXObject watermarkImage = PDImageXObject.createFromFileByExtension(
                    new File(imagePath), document);

            // 页边距（pt）
            float margin = 20;

            for (PDPage page : document.getPages()) {
                float pageWidth = page.getMediaBox().getWidth();
                float pageHeight = page.getMediaBox().getHeight();

                // 根据位置枚举计算图片的左下角坐标（PDF 坐标系原点在左下角）
                float x, y;
                switch (position) {
                    case TOP_LEFT:
                        x = margin;
                        y = pageHeight - height - margin;
                        break;
                    case TOP_RIGHT:
                        x = pageWidth - width - margin;
                        y = pageHeight - height - margin;
                        break;
                    case BOTTOM_LEFT:
                        x = margin;
                        y = margin;
                        break;
                    case BOTTOM_RIGHT:
                    default:
                        x = pageWidth - width - margin;
                        y = margin;
                        break;
                }

                try (PDPageContentStream cs = new PDPageContentStream(
                        document, page, PDPageContentStream.AppendMode.APPEND, true, true)) {

                    // 设置透明度（Logo 水印通常不需要半透明，但保留此参数以支持半透明场景）
                    if (alpha < 1.0f) {
                        PDExtendedGraphicsState graphicsState = new PDExtendedGraphicsState();
                        graphicsState.setNonStrokingAlphaConstant(alpha);
                        graphicsState.setStrokingAlphaConstant(alpha);
                        cs.setGraphicsStateParameters(graphicsState);
                    }

                    // 绘制图片：参数为 (图片对象, x坐标, y坐标, 宽度, 高度)
                    cs.drawImage(watermarkImage, x, y, width, height);
                }
            }

            document.save(outputPath);
            System.out.println("角落 Logo 水印已添加: " + outputPath);
        }
    }

    /**
     * 在 PDF 每页中心添加印章式水印（可旋转、半透明）
     *
     * <p>模拟实体印章效果：图片居中显示，可旋转一定角度，设置半透明使底层内容仍可读。
     * 适用于"已审核"、"已批准"、"作废"等印章场景。</p>
     *
     * @param inputPath    输入 PDF 文件路径
     * @param imagePath    印章图片文件路径（建议使用 PNG 透明底图）
     * @param outputPath   输出 PDF 文件路径
     * @param width        印章图片绘制宽度（pt）
     * @param height       印章图片绘制高度（pt）
     * @param angleDegrees 旋转角度（度），0 为水平，通常 15°~45°
     * @param alpha        透明度（0.0~1.0），建议 0.3~0.5
     */
    public static void addCenterStampWatermark(String inputPath, String imagePath, String outputPath,
            float width, float height, float angleDegrees, float alpha) throws IOException {
        try (PDDocument document = Loader.loadPDF(new File(inputPath))) {
            PDImageXObject watermarkImage = PDImageXObject.createFromFileByExtension(
                    new File(imagePath), document);

            for (PDPage page : document.getPages()) {
                float pageWidth = page.getMediaBox().getWidth();
                float pageHeight = page.getMediaBox().getHeight();

                try (PDPageContentStream cs = new PDPageContentStream(
                        document, page, PDPageContentStream.AppendMode.APPEND, true, true)) {

                    // 设置半透明
                    PDExtendedGraphicsState graphicsState = new PDExtendedGraphicsState();
                    graphicsState.setNonStrokingAlphaConstant(alpha);
                    graphicsState.setStrokingAlphaConstant(alpha);
                    cs.setGraphicsStateParameters(graphicsState);

                    // 将坐标系平移到页面中心并旋转
                    // 图片的左下角坐标将相对于旋转后的坐标系
                    float centerX = pageWidth / 2;
                    float centerY = pageHeight / 2;

                    if (angleDegrees != 0) {
                        // 有旋转时：平移到中心 → 旋转 → 偏移使图片居中
                        cs.transform(new org.apache.pdfbox.util.Matrix(
                                (float) Math.cos(Math.toRadians(angleDegrees)),
                                (float) Math.sin(Math.toRadians(angleDegrees)),
                                -(float) Math.sin(Math.toRadians(angleDegrees)),
                                (float) Math.cos(Math.toRadians(angleDegrees)),
                                centerX,
                                centerY));
                        // 在旋转后的坐标系中，图片中心对准原点
                        cs.drawImage(watermarkImage, -width / 2, -height / 2, width, height);
                    } else {
                        // 无旋转时：直接计算居中位置
                        cs.drawImage(watermarkImage, centerX - width / 2, centerY - height / 2, width, height);
                    }
                }
            }

            document.save(outputPath);
            System.out.println("居中印章水印已添加: " + outputPath);
        }
    }

    /**
     * 在 PDF 每页添加平铺图片水印（小图标按网格重复铺满整个页面）
     *
     * <p>将小图片按固定间距在页面上重复排列，形成满版水印效果。
     * 适用于版权保护、防伪等场景。</p>
     *
     * @param inputPath    输入 PDF 文件路径
     * @param imagePath    水印图片文件路径
     * @param outputPath   输出 PDF 文件路径
     * @param tileWidth    每个图标的绘制宽度（pt）
     * @param tileHeight   每个图标的绘制高度（pt）
     * @param alpha        透明度（0.0~1.0），建议 0.1~0.2
     */
    public static void addTiledImageWatermark(String inputPath, String imagePath, String outputPath,
            float tileWidth, float tileHeight, float alpha) throws IOException {
        try (PDDocument document = Loader.loadPDF(new File(inputPath))) {
            PDImageXObject watermarkImage = PDImageXObject.createFromFileByExtension(
                    new File(imagePath), document);

            // 平铺间距：图标之间的间隔（pt）
            float xGap = 40;
            float yGap = 40;

            for (PDPage page : document.getPages()) {
                float pageWidth = page.getMediaBox().getWidth();
                float pageHeight = page.getMediaBox().getHeight();

                try (PDPageContentStream cs = new PDPageContentStream(
                        document, page, PDPageContentStream.AppendMode.APPEND, true, true)) {

                    // 设置透明度
                    PDExtendedGraphicsState graphicsState = new PDExtendedGraphicsState();
                    graphicsState.setNonStrokingAlphaConstant(alpha);
                    cs.setGraphicsStateParameters(graphicsState);

                    // 按网格遍历，在每个位置绘制水印图片
                    // 步长 = 图标尺寸 + 间距
                    float xStep = tileWidth + xGap;
                    float yStep = tileHeight + yGap;

                    for (float y = 0; y < pageHeight; y += yStep) {
                        for (float x = 0; x < pageWidth; x += xStep) {
                            cs.drawImage(watermarkImage, x, y, tileWidth, tileHeight);
                        }
                    }
                }
            }

            document.save(outputPath);
            System.out.println("平铺图片水印已添加: " + outputPath);
        }
    }
}
