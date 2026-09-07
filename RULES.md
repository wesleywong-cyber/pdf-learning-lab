# pdf-learning-lab 项目规则

## Role
Expert in Java,PDF

## Core Architecture
- JDK 17
- iText 9.7.0

## 中文注释规范

本项目为 PDF/iText 学习实验室，所有 Java 示例文件需添加中文注释作为教学材料。注释应帮助学习者理解代码的**目的、原理和关键步骤**。

### 一、类级注释（必须）

每个示例类必须添加 Javadoc，包含：
- **章节编号与中英文名称**（如"第二章第10节：顺序签名（Sequential Signatures）"）
- **本类聚焦的核心主题**，用 1-3 句话概括
- **关键要点列表**（如适用），用 `-` 列出本类演示的重点

```java
/**
 * 第二章第11节：签名工作流（Signature Workflow）
 *
 * 演示一个完整的多方签名工作流，模拟真实的文档审批场景：
 * 1. Alice 作为文档作者进行认证签名
 * 2. Bob 填写审批意见后签署批准签名
 *
 * 核心要点：
 * - certify() 与 sign() 的区别
 * - fillOutAndSign() 将填写和签名合为一步
 */
```

### 二、方法级注释（必须）

- **public/protected 方法**：添加 Javadoc，说明方法的用途和核心行为
- **参数说明**：使用 `@param` 标注每个参数的含义（尤其是业务含义，而非仅重复类型名）
- **main 方法**：用 Javadoc 概述整体执行流程，方法体内用行内注释标注每个步骤

```java
/**
 * 对 PDF 文档执行单次签名操作
 *
 * @param keystore  密钥库的 classpath 路径
 * @param level     认证级别（AccessPermissions），控制签名后允许的文档修改范围
 * @param name      要签名的字段名称（如 "sig1"）
 */
```

### 三、行内注释规范

#### 3.1 需要注释的场景

| 场景                      | 示例                                                            |
|-------------------------|---------------------------------------------------------------|
| **关键 API 调用的目的**        | `// 使用追加模式签名，保留之前的所有签名`                                       |
| **业务逻辑说明**              | `// 设置认证级别为 FORM_FIELDS_MODIFICATION：签名后仅允许填写/修改表单字段`         |
| **初始化/准备步骤**            | `// 注册 Bouncy Castle 加密提供者`                                   |
| **分组标记**（main 方法中的多组实验） | `// === 第一组：Alice 认证签名 + Bob/Carol 批准签名 ===`                  |
| **错误示范标注**              | `// 未使用 useAppendMode()，直接覆写文档内容，导致原有签名失效`                    |
| **内部类/渲染器的核心原理**        | `// 重写 CellRenderer 的 draw 方法，在单元格渲染完成后利用 DrawContext 获取占据区域` |

#### 3.2 不需要注释的场景

| 场景                     | 说明                                                         |
|------------------------|------------------------------------------------------------|
| **静态常量（static final）** | 常量名已自解释，无需注释（除非有特殊的分组规则需说明）                                |
| **简单的变量赋值**            | 如 `String alias = ks.aliases().nextElement();` 这种一行代码意图明确的 |
| **重复代码块**              | 如果同一段逻辑在方法内已注释过一次，后续重复调用不需要再注释                             |

### 四、main 方法注释模式

main 方法是学习入口，注释应最为详尽：

```java
// 1. 环境准备（目录、加密提供者）
// 确保输出目录存在
File file = new File(DEST);
file.mkdirs();

// 注册 Bouncy Castle 加密提供者
BouncyCastleProvider provider = new BouncyCastleProvider();

// 2. 分组标记 + 流程说明
// === 第一组（RESULT_FILES[0..2]）：Alice 认证签名 + Bob/Carol 批准签名 ===
// Alice 以认证签名（允许填写表单字段）签署 sig1，
// 随后 Bob 和 Carol 分别以批准签名（未认证）签署 sig2 和 sig3
app.sign(ALICE, ...);
app.sign(BOB, ...);
app.sign(CAROL, ...);
```

### 五、内部类注释

内部类（如自定义 CellRenderer）需添加 Javadoc 说明其**核心原理**：

```java
/**
 * 自定义单元格渲染器：在布局表格单元格被绘制时，同步在 PDF 中创建对应的签名字段
 * 核心原理：重写 CellRenderer 的 draw 方法，在单元格渲染完成后利用 DrawContext
 * 获取单元格的占据区域（BBox），以此作为签名字段的外观矩形
 */
```

### 六、资源加载规则

所有 classpath 资源（密钥库、PDF 文件等）必须通过 `ClasspathUtil.getResourcePath()` 加载，**禁止**直接使用文件系统相对路径：

```java
// 正确 ✓
ks.load(new FileInputStream(ClasspathUtil.getResourcePath(keystore)), PASSWORD);

// 错误 ✗ — 依赖工作目录，运行位置不同会导致找不到文件
ks.load(new FileInputStream(keystore), PASSWORD);
```

### 七、注释语言与风格

- 注释统一使用**中文**
- 技术术语保留英文原名，括号内标注中文（如"认证签名（Certification）"）
- 注释应解释**为什么**（目的/原理），而非**做了什么**（代码本身已说明）
- 避免无意义的注释（如 `// 创建 PdfReader` 这种代码已明确表达的）

### 八、注释修改检查清单

为示例文件添加注释时，按以下顺序检查：

1. [ ] 类级 Javadoc 是否完整（章节号 + 主题 + 要点）
2. [ ] 所有 public/protected 方法是否有 Javadoc
3. [ ] main 方法是否有流程概述和分组标记
4. [ ] 关键 API 调用是否有目的说明
5. [ ] 错误示范是否有明确的警示标注
6. [ ] 资源加载是否使用了 `ClasspathUtil.getResourcePath()`
7. [ ] 修改后通过 `GetProblems` 验证无编译错误
