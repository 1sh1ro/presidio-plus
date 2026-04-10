# Presidio Plus - 中文版数据脱敏说明

**基于 Microsoft Presidio 的增强版数据保护与去标识化 SDK。**

本仓库是在 `microsoft/presidio` 基础上做的定制增强，重点解决内部数据清洗场景里常见的漏脱敏问题，尤其是：API Key、内部 URL、内部路径、内部项目名、飞书 Open ID，以及需要稳定映射的别名脱敏。

---

[![Build Status](https://github.com/microsoft/presidio/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/microsoft/presidio/actions/workflows/ci.yml)
[![MIT license](https://img.shields.io/badge/license-MIT-brightgreen.svg)](http://opensource.org/licenses/MIT)
![Release](https://img.shields.io/github/release/Microsoft/presidio.svg)

## 这个版本做了什么

相对原版 Presidio，这个分支主要补了几类适合内部语料清洗的规则：

- 新增 `ApiKeyRecognizer`，专门识别高风险密钥、Token、JWT、私钥块、连接串。
- 新增 `InternalUrlRecognizer`，只脱敏与公司域名/仓库相关的完整 URL，避免把公开文档链接一锅端。
- 新增 `InternalPathRecognizer`，识别本地绝对路径，避免泄露用户名、目录结构和工作区信息。
- 新增 `InternalProjectRecognizer`，识别显式项目名、仓库名、Jira/Ticket 编号以及可配置 deny list。
- 新增 `LarkOpenIdRecognizer`，识别飞书 `ou_xxx...` 用户标识。
- 新增 `stable_alias` anonymizer operator，把敏感值稳定映射成确定性别名，适合做可回看、可聚合的数据分析。
- 默认配置中已注册这些 recognizer，开箱即用。

## 这次补充/修改的规则

### 1. API Key / Token 识别增强

新增或强化了以下识别能力：

- OpenAI Key：`sk-...`、`sk-proj-...`、`sk-live-...`、`sk-test-...`
- GitHub Token：`ghp_...`、`gho_...`、`ghu_...`、`ghs_...`、`ghr_...`、`github_pat_...`
- Slack Token：`xoxb-...`、`xoxa-...` 等
- GitLab Token：`glpat-...`
- Hugging Face Token：`hf_...`
- AWS Access Key：`AKIA...`、`ASIA...` 等
- JWT：三段式 `header.payload.signature`
- Bearer Token：`Authorization: Bearer ...`
- 私钥块：`-----BEGIN ... PRIVATE KEY-----`
- 连接串 / DSN：`postgres://...`、`mongodb://...`、`redis://...`、`Server=...;Password=...`
- 带字段名的赋值形式：
  - `api_key=...`
  - `client_secret: ...`
  - `access_token = ...`
  - `OPENAI_API_KEY='...'`
  - JSON / 转义 JSON 里的 `apiKey`、`token`、`secret` 等字段

额外补上的漏网模式：

- UUID 风格 key：例如 `OPENAI_API_KEY='c1c6a1b3-7bcc-41f2-a2fa-64b21766706f'`
- 供应商 `cr_...` 风格 token：例如 `apiKey: "cr_5a119a..."`

这部分逻辑尽量只在“像 secret 的值”上触发，避免把 `changeme`、`example` 这类占位符误判成真实密钥。

### 2. URL 脱敏规则调整

`InternalUrlRecognizer` 目前遵循下面的策略：

- 只匹配**完整 URL**，必须以域名开头，比如 `https://...`、`git+https://...`
- **相对路径不脱敏**，例如：
  - `/api/v1/chat`
  - `./docs/setup.md`
  - `../assets/logo.png`
- 默认只脱敏与以下关键词相关的公司域名 / 仓库 URL，**大小写不敏感**：
  - `mindverse`
  - `midreal`
  - `macaron`
  - `mindlab`
- 除了站点域名外，也会识别仓库 URL 中 owner/repo 含这些关键词的情况，例如：
  - `https://github.com/MindLab-Research/...`
  - `https://api.github.com/repos/MINDLAB-RESEARCH/...`
  - `git+https://github.com/MindLab-Research/repo.git`
- 默认**不脱敏**无关的公开 URL，例如公开文档、第三方官网、Hugging Face、Volcengine、Midjourney 等。

也就是说，这一版的 URL 策略从“尽量多抓”改成了“按内部域名/仓库精准脱敏”，减少误杀。

### 3. 内部路径识别

`InternalPathRecognizer` 主要识别容易暴露本地环境的信息：

- Unix/macOS 绝对路径：`/home/alice/...`、`/Users/alice/...`、`/root/...`
- 常见工作区路径：`/workspace/...`、`/repos/...`、`/mnt/...`、`/vePFS-Mindverse/...`
- Windows 绝对路径：`C:\Users\alice\...`
- UNC 路径：`\\server\share\...`

默认不会脱敏：

- 普通 repo 相对路径
- `./README.md`
- `../../root/.bashrc`
- URL 里的 path 片段
- 类似 `openai/openai-python` 这种 repo slug

### 4. 内部项目名识别

`InternalProjectRecognizer` 关注的是“明确有业务语义”的项目标识，而不是所有看起来像单词的字符串：

- 显式字段赋值：`repo=atlas-core`、`namespace:payments-risk`、`app: cli_a945...`
- Jira / Ticket 编号：如 `ABC-1234`，但要求上下文里确实有 `jira`、`ticket`、`issue` 等词
- 可通过 deny list 指定公司内部项目名，进一步强制识别

这样可以减少把通用变量名、代码片段、公开 repo 名误判为内部项目。

### 5. 飞书 Open ID 识别

新增了 `LarkOpenIdRecognizer`：

- 识别格式：`ou_[a-z0-9]{16,64}`
- 用于脱敏飞书 / Lark 用户稳定标识，例如：`ou_cf31adb1a7b4b8635d13eea623deb99c`

### 6. 稳定别名脱敏

新增了 `stable_alias` operator：

- 同一个原始值，每次都会映射成同一个别名
- 支持 `prefix`、`salt`、`alias_length`、`template` 等参数
- 适合需要“保留关联关系，但不暴露原文”的场景

示例：

```python
from presidio_anonymizer.entities import OperatorConfig

operators = {
    "INTERNAL_PROJECT": OperatorConfig(
        "stable_alias",
        {"prefix": "PROJECT", "salt": "demo", "alias_length": 8},
    )
}
```

输出会类似：`<PROJECT_A1B2C3D4>`。

## 相关文件

如果你想直接看这次定制改动，重点文件在这里：

- `presidio-analyzer/presidio_analyzer/predefined_recognizers/generic/api_key_recognizer.py`
- `presidio-analyzer/presidio_analyzer/predefined_recognizers/generic/internal_url_recognizer.py`
- `presidio-analyzer/presidio_analyzer/predefined_recognizers/generic/internal_path_recognizer.py`
- `presidio-analyzer/presidio_analyzer/predefined_recognizers/generic/internal_project_recognizer.py`
- `presidio-analyzer/presidio_analyzer/predefined_recognizers/generic/lark_open_id_recognizer.py`
- `presidio-analyzer/presidio_analyzer/conf/internal_recognizers.yaml`
- `presidio-anonymizer/presidio_anonymizer/operators/stable_alias.py`

## 配置说明

新增 recognizer 已经接入默认配置，另外也提供了一份更聚焦内部清洗场景的配置：

- 默认注册入口：`presidio-analyzer/presidio_analyzer/conf/default_analyzer_full.yaml`
- recognizer 列表：`presidio-analyzer/presidio_analyzer/conf/default_recognizers.yaml`
- 内部场景示例配置：`presidio-analyzer/presidio_analyzer/conf/internal_recognizers.yaml`

`internal_recognizers.yaml` 里可以继续维护你自己的内部项目 deny list，例如：

```yaml
- name: Company internal project names
  type: custom
  supported_language: en
  supported_entity: INTERNAL_PROJECT
  deny_list:
    - atlas-core
    - payments-risk
    - phoenix
```

## 安装与运行

原版 Presidio 的安装和使用方式仍然适用：

1. 安装说明：<https://microsoft.github.io/presidio/installation/>
2. 快速开始：<https://microsoft.github.io/presidio/getting_started>
3. 文本脱敏：<https://microsoft.github.io/presidio/text_anonymization>
4. 图片脱敏：<https://microsoft.github.io/presidio/image-redactor>
5. 示例：<https://microsoft.github.io/presidio/samples/>

## 验证

这次定制补了对应测试，覆盖了新增规则和关键回归场景，包括：

- `presidio-analyzer/tests/test_api_key_recognizer.py`
- `presidio-analyzer/tests/test_internal_url_recognizer.py`
- `presidio-analyzer/tests/test_internal_path_recognizer.py`
- `presidio-analyzer/tests/test_internal_project_recognizer.py`
- `presidio-analyzer/tests/test_lark_open_id_recognizer.py`
- `presidio-anonymizer/tests/operators/test_stable_alias.py`

## 上游文档

如果你需要查看原版产品介绍、FAQ、贡献方式或完整能力说明，可以继续参考上游：

- 官方文档：<https://microsoft.github.io/presidio>
- FAQ：`docs/faq.md`
- 原仓库：<https://github.com/microsoft/presidio>

