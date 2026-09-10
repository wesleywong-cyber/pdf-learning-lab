package com.wex.pdfbox.watermark;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.rendering.ImageType;
import org.apache.pdfbox.rendering.PDFRenderer;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;

/**
 * PDF 转图片预览工具
 *
 * <p>将 PDF 的每一页渲染为图片，用于预览水印效果。
 * 这是 PDFBox 相比 iText 的<strong>独有优势</strong>——iText 需要额外模块才能实现 PDF 转图片，
 * 而 PDFBox 通过 {@link PDFRenderer} 原生支持。</p>
 *
 * <h3>核心原理</h3>
 * <p>{@link PDFRenderer} 内部使用 PDFBox 的页面渲染引擎，将 PDF 页面的内容流、
 * 字体、图片等资源光栅化为 {@link BufferedImage}。DPI（每英寸点数）越高，
 * 渲染的图片越清晰，但文件体积也越大。</p>
 *
 * <h3>DPI 参考值</h3>
 * <ul>
 *   <li><b>72 DPI</b>：屏幕预览质量，文件最小，适合快速预览</li>
 *   <li><b>150 DPI</b>：中等质量，适合一般预览和缩略图</li>
 *   <li><b>300 DPI</b>：打印质量，适合精确验证水印位置和清晰度</li>
 * </ul>
 *
 * <h3>使用方法</h3>
 * <p>修改 {@link #INPUT_PDF} 为本地 PDF 文件路径后直接运行 main 方法。
 * 生成的图片保存在 {@link #OUTPUT_DIR} 目录下。</p>
 */
public class WatermarkPreview {

    /** 输入 PDF 文件路径（本地绝对路径，按需修改） */
    public static final String INPUT_PDF = "F:/Projects/pdf-learning-lab/beginner/src/main/resources/pdfs/hello.pdf";

    /** 输出目录（预览图片保存位置） */
    public static final String OUTPUT_DIR = "F:/Projects/pdf-learning-lab/pdfbox-lab/temp/preview/";

    /** 默认渲染 DPI（150 适合预览） */
    public static final int DEFAULT_DPI = 150;

    public static void main(String[] args) throws IOException {
        // 确保输出目录存在
        new File(OUTPUT_DIR).mkdirs();

        // === 示例 1：将所有页面渲染为 PNG（无损，适合精确预览）===
        renderAllPagesToPng(INPUT_PDF, OUTPUT_DIR, DEFAULT_DPI);

        // === 示例 2：将第一页渲染为 JPEG（有损压缩，文件更小）===
        renderPageToJpeg(INPUT_PDF, OUTPUT_DIR + "page_1_preview.jpg", 0, DEFAULT_DPI);

        // === 示例 3：生成缩略图（72 DPI，快速预览）===
        renderPageToPng(INPUT_PDF, OUTPUT_DIR + "page_1_thumbnail.png", 0, 72);
    }

    /**
     * 将 PDF 的所有页面渲染为 PNG 图片
     *
     * <p>每页生成一个独立的 PNG 文件，文件名格式为 {@code page_N.png}（N 从 1 开始）。</p>
     *
     * @param inputPath  输入 PDF 文件路径
     * @param outputDir  输出目录路径
     * @param dpi        渲染 DPI（推荐 72/150/300）
     * @return 生成的图片文件数量
     */
    public static int renderAllPagesToPng(String inputPath, String outputDir, int dpi) throws IOException {
        try (PDDocument document = Loader.loadPDF(new File(inputPath))) {
            PDFRenderer renderer = new PDFRenderer(document);
            int totalPages = document.getNumberOfPages();

            System.out.println("PDF 共 " + totalPages + " 页，开始渲染...");

            for (int i = 0; i < totalPages; i++) {
                // 渲染指定页面为 BufferedImage（RGB 色彩模式）
                BufferedImage image = renderer.renderImageWithDPI(i, dpi, ImageType.RGB);

                // 保存为 PNG 格式（无损压缩）
                String outputPath = outputDir + "page_" + (i + 1) + ".png";
                ImageIO.write(image, "PNG", new File(outputPath));

                System.out.println("  第 " + (i + 1) + "/" + totalPages + " 页 → " + outputPath
                        + " (" + image.getWidth() + "x" + image.getHeight() + ")");
            }

            System.out.println("全部渲染完成！共生成 " + totalPages + " 张图片");
            return totalPages;
        }
    }

    /**
     * 将 PDF 的指定页面渲染为 PNG 图片
     *
     * @param inputPath  输入 PDF 文件路径
     * @param outputPath 输出图片文件路径（.png）
     * @param pageIndex  页面索引（从 0 开始，0 表示第一页）
     * @param dpi        渲染 DPI
     */
    public static void renderPageToPng(String inputPath, String outputPath, int pageIndex, int dpi)
            throws IOException {
        try (PDDocument document = Loader.loadPDF(new File(inputPath))) {
            PDFRenderer renderer = new PDFRenderer(document);

            // 渲染指定页面
            BufferedImage image = renderer.renderImageWithDPI(pageIndex, dpi, ImageType.RGB);

            // 保存为 PNG
            ImageIO.write(image, "PNG", new File(outputPath));

            System.out.println("第 " + (pageIndex + 1) + " 页已渲染为 PNG: " + outputPath
                    + " (" + image.getWidth() + "x" + image.getHeight() + ")");
        }
    }

    /**
     * 将 PDF 的指定页面渲染为 JPEG 图片
     *
     * <p>JPEG 是有损压缩格式，文件体积比 PNG 小很多，适合对精度要求不高的预览场景。</p>
     *
     * @param inputPath  输入 PDF 文件路径
     * @param outputPath 输出图片文件路径（.jpg）
     * @param pageIndex  页面索引（从 0 开始）
     * @param dpi        渲染 DPI
     */
    public static void renderPageToJpeg(String inputPath, String outputPath, int pageIndex, int dpi)
            throws IOException {
        try (PDDocument document = Loader.loadPDF(new File(inputPath))) {
            PDFRenderer renderer = new PDFRenderer(document);

            BufferedImage image = renderer.renderImageWithDPI(pageIndex, dpi, ImageType.RGB);

            // 保存为 JPEG 格式
            ImageIO.write(image, "JPEG", new File(outputPath));

            System.out.println("第 " + (pageIndex + 1) + " 页已渲染为 JPEG: " + outputPath
                    + " (" + image.getWidth() + "x" + image.getHeight() + ")");
        }
    }

    /**
     * 对比预览：将原始 PDF 和添加水印后的 PDF 并排渲染为图片
     *
     * <p>使用方式：先运行 TextWatermark 或 ImageWatermark 生成带水印的 PDF，
     * 然后调用此方法同时渲染原始和带水印的 PDF，方便对比查看水印效果。</p>
     *
     * @param originalPath  原始 PDF 文件路径
     * @param watermarkedPath 添加水印后的 PDF 文件路径
     * @param outputDir     输出目录
     * @param dpi           渲染 DPI
     */
    public static void compareBeforeAfter(String originalPath, String watermarkedPath,
            String outputDir, int dpi) throws IOException {
        new File(outputDir).mkdirs();

        // 渲染原始 PDF
        System.out.println("=== 原始 PDF ===");
        try (PDDocument doc = Loader.loadPDF(new File(originalPath))) {
            PDFRenderer renderer = new PDFRenderer(doc);
            for (int i = 0; i < doc.getNumberOfPages(); i++) {
                BufferedImage image = renderer.renderImageWithDPI(i, dpi, ImageType.RGB);
                String path = outputDir + "original_page_" + (i + 1) + ".png";
                ImageIO.write(image, "PNG", new File(path));
                System.out.println("  " + path);
            }
        }

        // 渲染水印 PDF
        System.out.println("=== 水印 PDF ===");
        try (PDDocument doc = Loader.loadPDF(new File(watermarkedPath))) {
            PDFRenderer renderer = new PDFRenderer(doc);
            for (int i = 0; i < doc.getNumberOfPages(); i++) {
                BufferedImage image = renderer.renderImageWithDPI(i, dpi, ImageType.RGB);
                String path = outputDir + "watermarked_page_" + (i + 1) + ".png";
                ImageIO.write(image, "PNG", new File(path));
                System.out.println("  " + path);
            }
        }

        System.out.println("对比预览生成完毕，请在 " + outputDir + " 中查看");
    }
}
