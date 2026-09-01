# pdf-learning-lab

> 一个用于学习和理解 PDF 文件格式底层结构的实验性项目。
>
> 通过手写最小化 PDF 文件，直观认识 PDF 的**对象类型**、**文件结构**和**解析机制**。

## Types（PDF 对象类型）

PDF 文件由若干**间接对象（Indirect Object）**组成，每个对象都有明确的类型。
以下是 PDF 规范中定义的所有基本数据类型：

| Type          | 中文说明   | Description                                  | Example                       | 备注                               |
|---------------|--------|----------------------------------------------|-------------------------------|----------------------------------|
| Null          | 空值     | the null value                               | `null`                        | 仅有一个值，常用于对象初始化或占位                |
| Boolean       | 布尔值    | true or false                                | `true`                        | 用于开关型标志，如 `/Printed true`        |
| Number        | 数值     | integer or floating point                    | `123`, `3.14159`              | 整数用于页码/长度，浮点数用于坐标/尺寸             |
| Text string   | 文本字符串  | delimited by parentheses                     | `(potato)`                    | 用圆括号包裹，支持 Unicode 转义序列 `\XXXX`   |
| Binary string | 二进制字符串 | hex delimited by angle brackets              | `<243f6a8885>`                | 用尖括号包裹的十六进制串，常用于文件 ID、加密数据       |
| Name          | 名称对象   | starts with `/`, used as keys or labels      | `/Span`                       | 以 `/` 开头的不可变标识符，是字典中的"键"         |
| Array         | 数组     | list of other types in square brakets        | `[(One) 2 /Three]`            | 可嵌套任意类型，如 `/Kids [3 0 R]` 存放页面引用 |
| Dictionary    | 字典     | name/value pairs surrounded by `<<` and `>>` | `<</ActualText <feff03c0> >>` | PDF 中最核心的复合结构，几乎所有对象都是字典         |
| Operator      | 操作符    | short keyword, only in content streams       | `BT`, `Tj`, `l`, `EMC`        | 内容流中的绘制指令，如 `BT` 开始文本、`Tj` 绘制文字  |
| Comment       | 注释     | `%` to end of the line                       | `%% Page 1`                   | `%` 开头到行尾，解析器会直接忽略               |

### 类型之间的关系

```
PDF 对象
├── 基本类型（不可再分）
│   ├── Null
│   ├── Boolean
│   ├── Number
│   ├── Text string
│   ├── Binary string
│   └── Name
├── 复合类型（由基本类型组合）
│   ├── Array      → 有序列表，元素可以是任意类型
│   └── Dictionary → 键值对集合，键必须是 Name，值可以是任意类型
└── 特殊类型
    ├── Operator   → 仅出现在内容流（Content Stream）中
    └── Comment    → 解析时直接忽略
```

## PDF 文件结构

一个合法的 PDF 文件由以下部分组成（从文件头到文件尾）：

```
┌─────────────────────────────────────────────
│  %PDF-x.x          文件头（版本声明）          
├─────────────────────────────────────────────
│  间接对象（Indirect Objects）                 
│  ├── Catalog（文档根对象）                    
│  ├── Pages（页面树根节点）                     
│  ├── Page（单个页面描述）                      
│  ├── Content Stream（页面内容流）              
│  ├── Font（字体定义）                          
│  └── ... 其他对象                             
├─────────────────────────────────────────────
│  xref                交叉引用表（对象索引）    
├─────────────────────────────────────────────
│  trailer             文件尾部（根对象引用等）   
├─────────────────────────────────────────────
│  startxref          xref 表的字节偏移量        
├─────────────────────────────────────────────
│  %%EOF              文件结束标记               
└─────────────────────────────────────────────
```

> 完整带注释的示例见：[minimal-pdf.txt](beginner/src/test/resources/minimal-pdf.txt)

### 常见对象类型
文档结构对象
* Catalog（/Type /Catalog）：它是PDF文档的根对象，就像是整个文档的入口。通过这个对象，程序能够访问文档中的其他部分，类似于一本书的总索引，从这里可以找到书中各个章节的位置。
* Pages（/Type /Pages）：这是页面树节点，其主要功能是管理所有页面。可以把它想象成一个文件夹，里面存放着文档中所有页面的信息，负责组织和协调这些页面。
* Page（/Type /Page）：代表单个页面，包含了该页面的尺寸（比如页面的大小是A4、A3等）、内容（页面上显示的文字、图片等）以及资源（如字体、图片等）。
* Info（/Type /Info）：包含文档的元信息，例如文档的标题、作者、创建时间等。这些信息就像是一本书的版权页，记录了关于文档的基本信息。
* Metadata（/Type /Metadata）：是基于XML的文档元数据，主要供PDF/A、XMP等标准使用。它可以提供更详细的文档相关信息，类似于对文档的详细描述。

资源对象
* Font（/Type /Font）：字体对象，用于定义文档中使用的字体信息，比如字体的名称、样式（加粗、倾斜等）。就像在写作时选择不同的字体来呈现内容。
* XObject（/Type /XObject）：外部对象，有图像（Image XObject）和表单（Form XObject）两种类型。图像XObject可以理解为文档中插入的图片，而表单XObject则类似于文档中的表格、调查问卷等可交互的元素。
* ColorSpace（/Type /ColorSpace）：颜色空间对象，用于定义文档中使用的颜色模式，比如RGB、CMYK等，就像画家选择不同的调色板来调配颜色。
* Pattern（/Type /Pattern）：图案填充对象，用于在文档中创建重复的图案，例如在背景中填充条纹、方格等图案。
* Shading（/Type /Shading）：渐变对象，用于创建颜色的渐变效果，比如从红色到蓝色的渐变色，可用于美化文档。

内容相关对象
* Stream（/Type /Stream）：流对象，用于存放二进制数据，这些数据可以是文本指令流（控制文档的排版、格式等）、图片数据（图像的二进制编码）、压缩数据（经过压缩处理的数据）。可以把它想象成一个容器，用来装各种类型的数据。
* Contents（/Type /Contents）：页面的内容流，描述了页面上的绘制操作，比如在哪里绘制文字、图片，如何绘制线条等，类似于一份绘制页面的说明书。

导航与交互对象
* Outline（书签）：代表文档的目录结构，就像一本书的目录，用户可以通过它快速定位到文档的不同章节。
* Annotation（注释）：用于在文档中添加批注、高亮显示某些内容或者进行评论，方便用户对文档进行标记和交流。
* Action（触发操作）：触发操作，例如跳转页面（点击某个链接可以跳转到文档的其他页面）、打开链接（点击后打开一个外部网页），增加了文档的交互性。

## 字体与编码系统

PDF 并不直接存储"字符信息"，而是存储"绘制指令"——包括字体、大小、坐标和字形路径等信息。
当 PDF 内容流中写入 `(Potato) Tj` 时，阅读器并不是简单地"显示文字"，而是需要经历一套完整的**字体选择 → 编码映射 → 字形查找**流程，才能最终将字符渲染为可见的字形（Glyph）。

### 文本渲染的核心流程

```
内容流中的字节值          编码映射              字形查找            渲染
─────────────────────────────────────────────────────────────────────
  0x50 0x6F 0x74...  →  Encoding 字典  →  Font 字形描述  →  页面像素
  （原始字节）          （字节→字符编码）    （编码→字形轮廓）   （光栅化绘制）
```

这个过程涉及三个关键角色：
* **字体字典（Font Dictionary）**：定义使用哪种字体，以及字体的子类型和度量信息
* **编码（Encoding）**：建立"字节值 → 字符名"的映射关系，决定每个字节代表哪个字符
* **字形描述（Glyph Description）**：描述每个字符的视觉形状（轮廓曲线、宽度等）

### 字体子类型（Font Subtype）

PDF 规范定义了多种字体子类型，分为**简单字体**和**复合字体**两大类：

**简单字体（Simple Fonts）**——每次只能使用一个编码，最多 256 个字形

| Subtype     | 说明                                                     |
|-------------|--------------------------------------------------------|
| `/Type1`    | PostScript Type 1 字体，经典的矢量字体格式，如 Helvetica、Times-Roman |
| `/MMType1`  | Multiple Master Type 1，支持参数化调节的 Type 1 扩展（已废弃）         |
| `/TrueType` | TrueType 字体，基于轮廓描述的字体格式，常见于 Windows 系统                 |
| `/Type3`    | 自定义字体，字形由 PDF 内容流自行绘制，灵活性最高但最复杂                        |

**复合字体（Composite Fonts）**——支持多字节编码，适合中日韩等多文字系统

| Subtype    | 说明                                           |
|------------|----------------------------------------------|
| `/Type0`   | Type 0 复合字体，包含一个 CIDFont 子对象和一个 CMap 编码映射    |
| `/CIDFont` | CID 字体，字形通过 CID（Character ID）编号来索引，不直接使用字符编码 |

> 本项目 `minimal-pdf.txt` 中使用的 `/Subtype /Type1` + `/BaseFont /Helvetica` 就是最简单的简单字体组合。

### 编码（Encoding）——字节到字符的桥梁

编码解决的核心问题是：**内容流中的一个字节值（0~255），到底对应哪个字符？**

PDF 支持以下几种编码方式：

**预定义编码（Predefined Encodings）**

| 编码名称                 | 说明                                  |
|----------------------|-------------------------------------|
| `/MacRomanEncoding`  | Macintosh 系统的 Roman 字符集             |
| `/WinAnsiEncoding`   | Windows ANSI 编码（基于 Latin-1，扩展了部分符号） |
| `/MacExpertEncoding` | Macintosh 专家字符集，包含小型大写字母、连字等特殊字形    |
| `/StandardEncoding`  | PDF 标准编码，Type 1 字体的默认编码方案           |

**自定义编码（Custom Encoding）**

当预定义编码无法满足需求时，可以通过 `/Differences` 数组逐一定义每个字符码的映射：

```
/Encoding <<
  /Type /Encoding
  /BaseEncoding /WinAnsiEncoding    % 先以 WinAnsi 为基础
  /Differences [
    128 /Euro                       % 将字节值 128 映射为欧元符号 €
    142 /Zcaron                     % 将字节值 142 映射为 Ž
  ]
>>
```

**ToUnicode CMap——从字节到 Unicode 的反向映射**

编码解决了"字节→字形"的映射，但阅读器还需要知道"这个字形是什么字符"，才能支持文本提取、搜索和复制。`ToUnicode` 流通过 CMap（Character Map）提供字节值到 Unicode 编码的映射：

```
/CIDToGIDMap /Identity     % CID 与 GID 一一对应
/ToUnicode <<               % Unicode 映射表
  /Length 280
>> stream
  beginbfchar
    <01> <0041>             % 字节 0x01 → Unicode U+0041（字母 A）
    <02> <0042>             % 字节 0x02 → Unicode U+0042（字母 B）
  endbfchar
endstream
```

> 如果没有 `ToUnicode` 映射，PDF 阅读器仍然能正确**显示**文字，但无法**复制或搜索**这些文字——这是 PDF 中"乱码但显示正常"问题的常见根源。

### 复合字体与 CJK 文字

对于中文、日文、韩文等包含数万个字符的语言，简单字体的 256 个字形上限远远不够。PDF 通过 **Type 0 复合字体** 来解决：

```
Type 0 复合字体
├── /Encoding  →  CMap（字符编码 → CID 的映射表）
│                 例如 /UniCNS-UTF16-H 用于繁体中文
└── /DescendantFonts → CIDFont（CID → 字形的映射）
                      包含字形轮廓、宽度、字体描述符等
```

* **CMap（Character Map）**：定义多字节字符编码到 CID 编号的映射，一个 CMap 可以处理数万甚至数十万个字符
* **CID（Character ID）**：字形的唯一编号，与具体的字符编码方案解耦
* **CIDFont**：包含所有 CID 对应的字形描述，通常以 OpenType/CFF 格式嵌入

### 结合项目实例

回到 `minimal-pdf.txt` 中的字体定义：

```
5 0 obj
<<
  /Type /Font
  /Subtype /Type1           % 简单字体：PostScript Type 1
  /BaseFont /Helvetica      % 字体名称：Helvetica
  /Encoding /WinAnsiEncoding % 编码方案：Windows ANSI
>>
endobj
```

以及内容流中的文本绘制指令：

```
BT
  /F1 24 Tf        % 选择字体 /F1（即上面的 Helvetica），字号 24pt
  72 720 Td        % 移动到坐标 (72, 720)
  (Potato) Tj      % 绘制字符串 "Potato"
ET
```

这里的渲染流程是：
1. `(Potato)` 中每个字符的 ASCII 字节值（P=0x50, o=0x6F, t=0x74...）
2. 通过 `/WinAnsiEncoding` 映射到对应的字符名（/P, /o, /t...）
3. Helvetica 字体根据字符名找到对应的字形轮廓
4. 在坐标 (72, 720) 处以 24pt 字号逐个绘制字形

> 这个例子之所以简单，是因为 Helvetica 是 PDF 的 14 种标准字体之一，阅读器内置了该字体，无需嵌入字体文件。如果使用非标准字体，则必须通过 `/FontFile`、`/FontFile2` 或 `/FontFile3` 将完整的字体数据嵌入到 PDF 中。

### PDF 标准 14 字体

所有 PDF 阅读器都必须内置以下 14 种标准字体，使用它们时无需嵌入字体数据：

| 字体族        | 常规体            | 粗体                | 斜体                   | 粗斜体                      |
|------------|----------------|-------------------|----------------------|--------------------------|
| 衬线体（Serif） | `/Times-Roman` | `/Times-Bold`     | `/Times-Italic`      | `/Times-BoldItalic`      |
| 无衬线体（Sans） | `/Helvetica`   | `/Helvetica-Bold` | `/Helvetica-Oblique` | `/Helvetica-BoldOblique` |
| 等宽体（Mono）  | `/Courier`     | `/Courier-Bold`   | `/Courier-Oblique`   | `/Courier-BoldOblique`   |
| 符号体        | `/Symbol`      | —                 | `/ZapfDingbats`      | —                        |

> 本项目中使用的 `/Helvetica` 正是 14 种标准字体之一，因此字体对象中不需要嵌入任何字体文件数据。

## 项目模块

| 模块         | 说明                      |
|------------|-------------------------|
| `beginner` | 入门实验：手写最小化 PDF，理解底层对象结构 |