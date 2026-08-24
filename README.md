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

## 项目模块

| 模块         | 说明                      |
|------------|-------------------------|
| `beginner` | 入门实验：手写最小化 PDF，理解底层对象结构 |