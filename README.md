# kkFileView 指纹识别与漏洞检测工具（Go 实现）

## 📌 项目简介

本项目是一个基于 Go 语言开发的轻量级安全检测工具，用于：

- 识别目标网站是否使用 **kkFileView**
- 自动提取组件版本（支持 beta / SNAPSHOT）
- 基于版本范围进行漏洞匹配
- 支持单目标与批量扫描
- 输出检测结果到文件

------

## 🚀 功能特性

- ✅ kkFileView 指纹识别
- ✅ `/record` 页面精准版本提取
- ✅ 支持版本格式：
  - `4.4.0`
  - `4.4.0-beta`
  - `4.3.0-SNAPSHOT`
- ✅ 版本范围漏洞匹配（非单点匹配）
- ✅ 批量扫描（多线程）
- ✅ 结果输出到文件（支持自定义路径）
- ✅ 测试版本风险提示（beta / SNAPSHOT）

------

## 🧠 技术原理

### 1️⃣ 指纹识别

通过以下方式判断是否为 kkFileView：

- 首页关键字匹配（`kkFileView`）
- 特征路径探测：
  - `/record`
  - `/kkfileview/record`

------

### 2️⃣ 版本提取

从 `/record` 页面中提取：

```html
2024年04月15日，v4.4.0-beta版本
```

使用正则匹配：

```text
v\d+\.\d+\.\d+(?:-[a-zA-Z0-9]+)?
```

------

### 3️⃣ 版本比较机制

支持：

```text
4.4.0-beta < 4.4.0
```

实现：

- 主版本比较（数字）
- 后缀比较（beta / snapshot）

------

### 4️⃣ 漏洞匹配（范围判断）

示例：

```text
4.2.0 <= version <= 4.4.0-beta
```

## ⚙️ 编译方法

```bash
go build -o KKFDetector.exe
```

------

## 📖 使用方法

### 单个目标

```bash
KKFDetector.exe -u http://example.com
```

------

### 批量检测

```bash
KKFDetector.exe -t urls.txt
```

------

### 指定输出路径

```bash
KKFDetector.exe -t urls.txt -o d:\result.txt
```

------

## 📄 输入文件格式（urls.txt）

```text
http://test1.com
http://test2.com
example.com
```

------

## 📊 输出示例

```text
http://xxx.com -> kkFileView [4.4.0-beta]
  [!] 警告：测试版本，可能存在未修复漏洞
  漏洞：
    - 任意文件上传漏洞

http://yyy.com -> kkFileView [4.4.0]
  漏洞：
    - CVE-2025-4538
```

------

## ⚠️ 注意事项

- 本工具仅用于：
  - 合法授权测试
  - 本地安全研究
- 请勿用于非法用途

------

## 🔥 可扩展方向

-  增加漏洞 PoC 验证（真实利用检测）
-  支持更多组件（nginx / Tomcat / SpringBoot）
-  GUI 界面集成（Fyne / Walk）
-  JSON 输出格式
-  指纹库外部化（类似 Wappalyzer）

------

## 👨‍💻 开发环境

- Go 版本：1.18+
- 操作系统：Windows / Linux / macOS

------

## 📜 License

本项目采用 MIT许可证 开源。
