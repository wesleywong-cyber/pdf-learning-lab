package com.wex.itext.signatures;

import java.util.Objects;

/**
 * Classpath 资源路径解析工具类
 * <p>
 * 将 classpath 相对路径（如 "encryption/alice.p12"）解析为文件系统的绝对路径，
 * 供 {@code FileInputStream} 等需要绝对路径的 API 使用。
 * <p>
 * 解决问题：直接使用文件系统相对路径（如 {@code new FileInputStream("encryption/alice.p12")}）
 * 会依赖 JVM 的工作目录，导致在不同 IDE 或构建工具下运行时找不到文件。
 * 通过 ClassLoader 从 classpath（src/main/resources）中查找资源，可确保路径的可靠性。
 *
 * @author WangPanYong
 * @since 2026/09/01
 */
public class ClasspathUtil {

    /**
     * 将 classpath 相对路径解析为文件系统的绝对路径
     * <p>
     * 通过 ClassLoader 在 classpath 中查找资源，并返回其在文件系统中的绝对路径。
     * 如果资源不存在，抛出 {@link NullPointerException}。
     *
     * @param resource classpath 相对路径（相对于 src/main/resources），如 "encryption/alice.p12"
     * @return 资源在文件系统中的绝对路径字符串
     * @throws NullPointerException 资源在 classpath 中未找到时抛出
     * @author WangPanYong
     * @since 2026/09/01 13:20
     */
    public static String getResourcePath(String resource) {
        return Objects.requireNonNull(ClasspathUtil.class.getClassLoader().getResource(resource), "Resource not found: " + resource).getPath();
    }

    public static void main(String[] args) {
        // 测试解析 img/1t3xt.gif 的绝对路径
        System.out.println(getResourcePath("img/1t3xt.gif"));
    }
}
