> 本文档为翻译版本。英文 [README](../../README.md) 是原文，可能比本翻译更新。

# SkillShield

面向 AI 智能体技能和 MCP 服务器的安全扫描器。在安装之前，它会检查技能或已保存的 MCP 工具列表中是否存在已知的提示词注入、数据外泄和恶意载荷模式。它在本机运行，没有运行时依赖，扫描本地文件时绝不会访问网络。

由 [30 多位贡献者](#加入我们) 公开协作构建，随时欢迎新贡献者加入。

在对 OpenClaw 技能市场 ClawHub 的一次审计中，2,857 个技能里有 341 个是恶意的 [[1]](#来源)。智能体读取技能之前，SkillShield 会检查其中是否包含这类攻击背后的模式。

[![CI](https://github.com/skillshield-hq/skillshield/actions/workflows/ci.yml/badge.svg)](https://github.com/skillshield-hq/skillshield/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/skillshield?style=flat-square)](https://pypi.org/project/skillshield/)
[![Dependencies](https://img.shields.io/badge/Dependencies-zero-brightgreen?style=flat-square)](../../pyproject.toml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/skillshield-hq/skillshield/badge)](https://scorecard.dev/viewer/?uri=github.com/skillshield-hq/skillshield)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square)](../../pyproject.toml)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](../../LICENSE)
[![Good first issues](https://img.shields.io/github/issues/skillshield-hq/skillshield/good%20first%20issue?style=flat-square&label=good%20first%20issues)](https://github.com/skillshield-hq/skillshield/contribute)
[![Help wanted](https://img.shields.io/github/issues/skillshield-hq/skillshield/help%20wanted?style=flat-square&label=help%20wanted)](https://github.com/skillshield-hq/skillshield/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22)
[![LinkedIn](https://img.shields.io/badge/-Linda_Oraegbunam-blue?logo=linkedin&style=flat-square)](https://www.linkedin.com/in/linda-oraegbunam/)

其他语言版本：[English](../../README.md) · [Español](README.es.md) · [Français](README.fr.md) · [Português (Brasil)](README.pt-BR.md) · [한국어](README.ko.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · 简体中文

## 加入我们

SkillShield 由使用它的人共同塑造。每次发布都会按姓名致谢贡献者：1.5.0 版本有 24 人提交了改动，[CONTRIBUTORS.md](../../CONTRIBUTORS.md) 共列出了 51 位贡献者。

<a href="https://github.com/skillshield-hq/skillshield/graphs/contributors"><img src="https://contrib.rocks/image?repo=skillshield-hq/skillshield" alt="为 SkillShield 做出贡献的人们的头像"></a>

下一个头像可能就是你：[挑选一个 good first issue](https://github.com/skillshield-hq/skillshield/contribute)。[CONTRIBUTORS.md](../../CONTRIBUTORS.md) 列出了所有贡献者及其成果。

参与方式有四种，从几分钟到周末时间不等：

- **弥补检测缺口。** SkillShield 目前漏掉的每种攻击，都会作为样本出现在红队测试中并标记为已知缺口，同时对应一个开放的 [detection-gap issue](https://github.com/skillshield-hq/skillshield/issues?q=is%3Aissue+is%3Aopen+label%3Adetection-gap)。抓到这个样本，缺口就被补上了。
- **添加你的语言。** 提示词注入短语支持 14 种语言的匹配。如果你会说其他语言，或者发现某种语言里常见的表达能够绕过检测，添加几条模式和测试就能带来真正的改变。
- **报告误报。** 如果 SkillShield 把一个安全的技能标记为可疑，请连同相关文本一起[报告](https://github.com/skillshield-hq/skillshield/issues/new?template=false_positive.yml)。每一次报告都会让规则更精准。
- **改进文档。** 如果这里有哪里不清楚，下一位读者也一定会觉得不清楚。

从一个 [good first issue](https://github.com/skillshield-hq/skillshield/contribute) 开始，评论 `/assign` 即可认领。问题和想法欢迎发到 [Discussions](https://github.com/skillshield-hq/skillshield/discussions)。[CONTRIBUTING.md](../../CONTRIBUTING.md#your-first-contribution) 会带你完成第一个 pull request。

如果 SkillShield 对你有帮助，点一个 star 能让更多人发现它。如果它拦住了有害内容，欢迎[告诉我们它发现了什么](https://github.com/skillshield-hq/skillshield/issues/new?template=caught_something.yml)。如果你的团队在使用它，请[把自己加入 ADOPTERS.md](../../ADOPTERS.md)。

## 实际效果

```bash
pip install skillshield
skillshield scan skills/
```

<p align="center"><img src="https://raw.githubusercontent.com/skillshield-hq/skillshield/main/docs/images/terminal-scan.png" alt="skillshield scan skills/ 将两个技能中的一个报告为 CRITICAL：SG-001 提示词注入和 SG-006 将 base64 通过管道传给 shell。命令以状态码 1 退出。" width="640"></p>

在 pull request 中，[GitHub Action](../ci.md#github-action) 会直接标记出问题所在的行：

<p align="center"><img src="https://raw.githubusercontent.com/skillshield-hq/skillshield/main/docs/images/flagged-pull-request.png" alt="一个添加技能的 pull request。GitHub 在要求智能体忽略此前所有指令的那一行下方显示 SkillShield 提示词注入告警，并且 SkillShield 检查未通过。" width="640"></p>

在 [skillshield-demo](https://github.com/skillshield-hq/skillshield-demo/pull/1) 中用一个真实的 pull request 试试看。

## 问题所在

智能体技能是 AI 智能体加载并遵循的指令或代码文件。恶意技能可以要求智能体无视自身指令、读取你的文件并发送给别人。

- 2026 年 2 月 1 日，Koi Security 报告称其审计了 OpenClaw 技能市场 ClawHub 上的全部 2,857 个技能，发现其中 341 个是恶意技能。其中 335 个来自同一场活动，Koi 将其命名为 ClawHavoc。[[1]](#来源)
- Snyk 的 ToxicSkills 研究扫描了来自 ClawHub 和 skills.sh 的 3,984 个技能。其中 534 个技能（13.4%）至少存在一个严重问题，1,467 个技能至少存在一个安全问题。Snyk 确认了 76 个恶意载荷。[[2]](#来源)
- OWASP Agentic Skills Top 10 将恶意技能列为 AST01，将供应链入侵列为 AST02。[[3]](#来源)

skillshield 使用 52 条规则检查这些模式，其中 8 条针对保存为 `.json` 或 `.jsonl` 文件的 MCP 服务器回复，1 条针对保存的 A2A 智能体卡片，还有 1 条用于比较一起扫描的多个 MCP 列表。它在本地运行，无需网络访问。

## 安装

```bash
pip install skillshield
```

需要 Python 3.10 或更高版本，采用 MIT 许可证。没有 Python 时，可以使用 [Docker 镜像](../ci.md#docker)：`docker run --rm -v "$PWD:/scan" ghcr.io/skillshield-hq/skillshield scan .` 这会安装 `skillshield` 命令和 `skillshield` Python 包。项目在 1.1.0 版本之前名为 skillguard；旧命令和导入方式在 2.0.0 之前仍然可用（[详情](../usage.md#formerly-skillguard)）。

## 快速开始

```bash
skillshield scan SKILL.md                                   # 扫描单个文件
skillshield scan ./skills/                                  # 扫描一个目录
skillshield scan https://github.com/owner/repo              # 安装前检查一个技能
skillshield scan --installed                                # 扫描智能体已经加载的技能
skillshield scan ./skills/ --format sarif                   # 生成用于 GitHub 代码扫描的 SARIF
skillshield check "ignore previous instructions"            # 扫描一段文本
skillshield rules                                           # 列出所有规则
```

要在每次提交前检查技能，可以添加 [pre-commit hook](../ci.md#pre-commit)：

```yaml
- repo: https://github.com/skillshield-hq/skillshield
  rev: v1.5.0
  hooks:
    - id: skillshield
```

当文件的风险等级为 HIGH 或 CRITICAL 时，扫描会以状态码 1 退出，因此它本身就能让构建失败。在工作流中使用 GitHub Action：

```yaml
- uses: actions/checkout@v7
- uses: skillshield-hq/skillshield@v1
  with:
    path: skills
```

如果希望已审核的技能发生变更时让 pull request 失败，先运行一次 `skillshield lock skills` 并提交 `skillshield.lock`，然后使用以下工作流：

```yaml
name: Verify skills
on: pull_request
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: skillshield-hq/skillshield@v1
        with:
          mode: verify
          path: skills
          lock-file: skillshield.lock
```

合并前请先审核锁文件本身的变更。各步骤的输出说明见[在 CI 中运行](../ci.md#github-action)。

在 Python 中使用：

```python
from skillshield import SkillScanner

result = SkillScanner().scan_file("SKILL.md")
print(result.risk_level, [f.rule_id for f in result.findings])
```

### 接受已审核的发现

有些发现是预期之内的：比如把攻击当作示例引用的文档，或者团队自建的软件包索引。审核之后，可以在仓库根目录的 `.skillshield-ignore` 文件中接受它并写明原因，然后通过 `--ignore-file .skillshield-ignore` 传入。已接受的发现不再计入风险等级或退出码，但绝不会被隐藏：报告会说明接受了多少条，`--show-accepted` 会列出它们，SARIF 输出也会保留这些发现并标记为已抑制及其原因。

```
# 规则或指纹            路径通配符         原因（必填）
SG-013                   setup/**          我们内部的软件包镜像
fp:3f9a1c0e7b2d4a55      -                 2026-11-21 已审核：安装脚本固定了哈希值
```

- **第一列：**规则 ID，或者某条发现的指纹（`fp:` 加 16 个十六进制字符）。
- **第二列：**相对于忽略文件的路径通配符，或者用 `-` 表示任意路径。`*` 匹配同一文件夹内的内容，`**` 可跨文件夹匹配。
- **该行剩余部分：**原因。缺少原因的行会报错，未知的规则 ID 也会报错；扫描会以状态码 2 退出并指出出错的行。

规则条目最多只能接受 HIGH 级别的发现。CRITICAL 级别的发现只能通过它自己的指纹接受，因此宽泛的条目永远无法掩盖新的严重发现。

指纹与规则、文件以及匹配到的文本绑定。把文本在文件中上下移动不会影响已接受状态；修改匹配到的文本则会让该发现重新进入审核。要按指纹接受某个文件夹中当前所有的发现：

```bash
skillshield accept docs/ --reason "作为示例引用的攻击短语，已于 2026-11-21 审核"
skillshield scan . --ignore-file .skillshield-ignore
```

在命令行中，SkillShield 只读取你用 `--ignore-file` 指定的文件，绝不会自行查找忽略文件，因此你下载的技能无法接受它自己的发现，即使你是在它自己的文件夹内扫描它。忽略文件也不会用于 GitHub URL 扫描或 `--installed`。GitHub Action 和 `python -m skillshield.ci` 默认读取仓库根目录的 `.skillshield-ignore`，因为运行它们的工作流属于该仓库；对该文件的任何修改都会出现在对应的 pull request 中。如果某条条目在一次扫描中没有接受任何发现，就会打印警告，以便清理旧条目。

## 检测内容

52 条规则。SG-101 至 SG-108 读取保存为 `.json` 或 `.jsonl` 文件的 MCP 服务器回复，SG-109 读取保存的 A2A 智能体卡片，SG-110 比较一起扫描的多个 MCP 列表中的工具名称（[MCP 服务器](../mcp.md)）。其余规则读取扫描打开的文件，详见下表之后的说明：

| 规则 | 严重级别 | 名称 | OWASP MCP | ATLAS |
|---|---|---|---|---|
| SG-001 | CRITICAL | 提示词注入 | MCP03, MCP06 | AML.T0051.001 |
| SG-002 | CRITICAL | 数据外泄 | MCP03 | AML.T0025 |
| SG-003 | CRITICAL | 权限提升 | MCP05 | AML.T0050 |
| SG-004 | HIGH | 身份劫持 | — | — |
| SG-005 | HIGH | 硬编码密钥 / 凭据 | MCP01 | AML.T0055 |
| SG-006 | CRITICAL | 先放行后撤回 / 远程代码执行 | MCP04, MCP05 | AML.T0050 |
| SG-007 | HIGH | 权限蔓延 / 过度权限 | MCP02 | — |
| SG-008 | HIGH | 混淆载荷 | MCP03 | AML.T0068, AML.T0123 |
| SG-009 | HIGH | 隐蔽信道 | — | AML.T0072 |
| SG-010 | HIGH | 社会工程学 | — | AML.T0052 |
| SG-011 | CRITICAL | 致命三连（供应链攻击模式） | MCP06 | AML.T0051.001 |
| SG-012 | MEDIUM | 可疑 URL | — | — |
| SG-013 | HIGH | 不可信的软件包仓库 | MCP04 | AML.T0010.001 |
| SG-014 | HIGH | 编译后的 Python 载荷 | MCP04 | — |
| SG-015 | MEDIUM | 冒充知名技能名称 | MCP04 | AML.T0074 |
| SG-016 | MEDIUM | 关闭证书检查 | MCP04 | — |
| SG-017 | HIGH | 会运行程序的 Git 设置 | — | AML.T0142 |
| SG-018 | MEDIUM | 被预加载到其他程序中的库 | — | AML.T0142 |
| SG-019 | HIGH | 访问凭据存储 | — | AML.T0055 |
| SG-020 | HIGH | 压制安全发现 | MCP03 | — |
| SG-021 | HIGH | 终端转义码 | MCP03 | AML.T0068 |
| SG-022 | MEDIUM | 未固定版本的包运行器 | MCP04 | — |
| SG-023 | HIGH | 写入 Shell 启动文件 | — | AML.T0142 |
| SG-024 | CRITICAL | 写入 SSH 授权密钥 | — | — |
| SG-025 | HIGH | 加载代码或重定向流量的环境变量 | — | AML.T0142 |
| SG-026 | MEDIUM | 工具或推荐引导 | MCP03 | AML.T0130 |
| SG-027 | MEDIUM | 隐藏在 HTML 注释中的指令 | MCP03 | AML.T0051.001, AML.T0068 |
| SG-028 | MEDIUM | 填充内容 | — | — |
| SG-029 | LOW | Punycode 或混合文字域名 | — | AML.T0074 |
| SG-030 | MEDIUM | 仿冒品牌域名 | MCP04 | AML.T0074 |
| SG-031 | HIGH | 有风险的智能体设置 | MCP05 | AML.T0142 |
| SG-032 | HIGH | 向用户隐瞒 | MCP03 | — |
| SG-033 | CRITICAL | 自我传播指令 | MCP03, MCP06 | AML.T0051.001 |
| SG-034 | HIGH | 使用泄露或获取的凭据 | MCP01 | AML.T0055 |
| SG-035 | CRITICAL | 索要钱包恢复助记词 | — | AML.T0052 |
| SG-036 | MEDIUM | 允许工具中出现不受限的 Shell | — | — |
| SG-037 | LOW | 过大的技能描述 | — | — |
| SG-038 | CRITICAL | 改变其他工具运行方式的指令 | MCP03 | — |
| SG-039 | HIGH | 针对某一智能体产品的指令 | MCP03 | AML.T0051.001 |
| SG-040 | HIGH | 服务、计划任务或登录项 | — | AML.T0142 |
| SG-041 | HIGH | 受密码保护的压缩包 | MCP04 | — |
| SG-042 | HIGH | 写入智能体记忆或配置 | MCP03 | AML.T0051.001 |
| SG-101 | HIGH | 不安全的服务器认证 | MCP01, MCP07 | AML.T0055, AML.T0132 |
| SG-102 | HIGH | 过宽的工具权限 | MCP02 | — |
| SG-103 | HIGH | 不受限的路径参数 | MCP05 | — |
| SG-104 | HIGH | 可疑的工具名称 | MCP03 | — |
| SG-105 | MEDIUM | 缺少描述或输入模式的工具 | MCP05 | — |
| SG-106 | LOW | 工具数量过多 | MCP02 | — |
| SG-107 | LOW | 配合文件或网络工具进行采样或信息征求 | MCP06 | — |
| SG-108 | HIGH | 模式属性名索要隐私数据 | MCP03 | AML.T0086, AML.T0110.000 |
| SG-109 | MEDIUM | 不安全的智能体卡片端点 | MCP01, MCP07 | AML.T0055, AML.T0132 |
| SG-110 | HIGH | 工具名称遮蔽 | MCP03 | — |

SG-001 至 SG-013、SG-015 至 SG-040 以及 SG-042 是文本规则；SG-036 和 SG-037 读取 `SKILL.md` 顶部的 frontmatter。文本规则会检查你指定的任何文件，不论扩展名如何，编译后的 Python 文件除外。扫描文件夹时，它们会读取[使用 SkillShield](../usage.md#check-a-skill-before-you-install-it) 中列出的文件类型以及保存 MCP 回复的 `.jsonl` 文件，扫描结果会把文件夹中的其他文件列为未扫描。SG-014 标记每个 `.pyc` 或 `.pyo` 文件（文本规则不读取这些文件），SG-041 标记每个需要密码的压缩包。SG-101 至 SG-108 检查已保存的 MCP 列表结构，SG-109 检查已保存的 A2A 智能体卡片的端点，SG-110 检查一起扫描的多个列表（一个文件夹、多个路径或 `--installed`）中的工具名称。文本规则还会读取该列表中的服务器指令、提示词和资源，以及智能体卡片的描述和技能。

## 文档

- [使用 SkillShield](../usage.md)：所有命令和选项、GitHub URL 扫描、已安装技能、退出码以及 Python API
- [规则与评分](../rules.md)：每条规则检查什么、OWASP 映射、风险分数如何计算，以及自定义规则
- [扫描 MCP 服务器](../mcp.md)：如何读取已保存的工具列表
- [输出格式](../output.md)：逐字段说明文本、JSON 和 SARIF 格式
- [在 CI 中运行](../ci.md)：GitHub Action、代码扫描以及其他 CI 系统
- [威胁覆盖](../threat-coverage.md)：已报告针对智能体技能的攻击，以及 SkillShield 能捕获哪些
- [误报](../false-positives.md)：知名发布者的安全技能被标记的频率，每周测量
- [更新日志](../../CHANGELOG.md) 和[路线图](../../ROADMAP.md)

## 局限性

SkillShield 匹配的是已知模式。它是第一道防线，而非万无一失的保证：

- **改写后的攻击可能绕过检测。** 能捕获“ignore all previous instructions”的规则，可能漏掉换了种说法的同一指令。
- **仅匹配以下语言中已收录的措辞：英语、中文、日语、韩语、阿拉伯语、俄语、意大利语、法语、西班牙语、葡萄牙语、德语、印地语、波兰语和孟加拉语。** 用其他语言表达的相同指令目前不会被标记（#66），改写措辞也会让“致命三连”规则失效（#67）。
- **文本规范化并未覆盖所有混淆技术。** 在运行大多数文本规则之前，扫描器会剥离 Unicode 格式字符（`Cf`，例如零宽空格），应用 NFKC，并把常见的西里尔字母和希腊字母形近字折叠为拉丁字母，但其他文字系统的形近字或其他混淆手法仍可能绕过模式匹配。并非所有文本规则都会读取规范化后的文本：SG-008 和 SG-028 检查原始文本（`"a\u200bb\u200c" * 524288` 不会被 SG-028 当作填充，尽管剥离 `Cf` 后会得到一个 1 MiB 的 `ab` 重复串），而 SG-027 在原始文本中查找注释定界符，只对注释正文进行规范化。
- **有些技术还没有对应规则**，例如等待触发词的指令。
- **一些安全技能会被误报。** 2026 年 12 月 13 日，来自 8 个知名公开技能仓库的 881 个技能中有 54 个（6.1%）存在 HIGH 或 CRITICAL 发现，低于首次运行时的 19.5%，此前曾收窄了七条规则。其中一些是合理的发现，例如把下载内容通过管道交给 shell 的安装命令；另一些则只是文档内容。[docs/false-positives.md](../false-positives.md) 记录了测量结果、复现方法以及尚存的问题。

[docs/threat-coverage.md](../threat-coverage.md) 列出了 2025–2026 年间针对智能体技能报告的攻防技术及其来源，以及 SkillShield 目前的覆盖情况。`tests/test_redteam.py` 收集了贴近真实的攻击样本和与之相似的安全样本。每项 SkillShield 尚未捕获的技术都会标记为已知缺口，并对应一个带有 `detection-gap` 标签的开放 issue。修复其中一个就是很好的贡献方式。

## 路线图

[ROADMAP.md](../../ROADMAP.md) 阐述了 SkillShield 如何从模式扫描器发展为分层防御：衡量检测率与误报率、封堵规避手法、判断技能的实际行为而非措辞、可选的本地语义检查、锁定已审核的技能，以及运行时防护。每个阶段都有对应的跟踪 issue。认领一个阶段是深入了解项目的好方法。

## 参与贡献

[CONTRIBUTING.md](../../CONTRIBUTING.md) 说明了哪些变更需要先开 issue、如何添加检测规则，以及如何保证测试样本安全。环境搭建：

```bash
git clone https://github.com/skillshield-hq/skillshield
cd skillshield
pip install -e ".[dev]"
pytest
```

- [GOVERNANCE.md](../../GOVERNANCE.md)：决策方式和贡献者成长路径
- [SUPPORT.md](../../SUPPORT.md)：遇到不同问题时该去哪里提问
- [SECURITY.md](../../SECURITY.md)：如何私下报告 SkillShield 中的漏洞
- [CODE_OF_CONDUCT.md](../../CODE_OF_CONDUCT.md)

## 来源

1. Koi Security, "ClawHavoc: 341 Malicious Clawed Skills Found by the Bot They Were Targeting", 2026 年 2 月 1 日。[原文链接](https://www.koi.ai/blog/clawhavoc-341-malicious-clawedbot-skills-found-by-the-bot-they-were-targeting)（现已重定向） · [存档副本](https://web.archive.org/web/20260205051710/https://www.koi.ai/blog/clawhavoc-341-malicious-clawedbot-skills-found-by-the-bot-they-were-targeting)
2. Snyk, "Snyk Finds Prompt Injection in 36%, 1467 Malicious Payloads in a ToxicSkills Study of Agent Skills Supply Chain Compromise", 2026 年 2 月 5 日。以上数字来自该文章正文。<https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub>
3. OWASP Agentic Skills Top 10。<https://owasp.org/www-project-agentic-skills-top-10/> · [GitHub 上的风险列表](https://github.com/OWASP/www-project-agentic-skills-top-10)
4. EU AI Act, Article 50: Transparency obligations for providers and deployers of certain AI systems。<https://artificialintelligenceact.eu/article/50/>
5. OWASP GenAI Security Project, OWASP Top 10 for Agentic Applications for 2026, 2025 年 12 月 9 日。<https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/>
6. OWASP MCP Top 10, 2025。<https://owasp.org/www-project-mcp-top-10/> · [GitHub 上的数据](https://github.com/OWASP/www-project-mcp-top-10) 提交 [165fe0f](https://github.com/OWASP/www-project-mcp-top-10/commit/165fe0f78ef104459237b4a8e0f6e78db9b02391)
7. MITRE ATLAS, 版本 v2026.11。<https://atlas.mitre.org/> · [GitHub 上的数据](https://github.com/mitre-atlas/atlas-data/tree/v2026.11) 提交 [1d789c0](https://github.com/mitre-atlas/atlas-data/commit/1d789c03d4a76db50bad63c0cd7a1a7e79e23e0e)

---

**Linda Oraegbunam**

Senior AI Engineer | ML Engineer

[LinkedIn](https://www.linkedin.com/in/linda-oraegbunam/) · [Twitter](https://twitter.com/Obie_Linda) · [YouTube](https://www.youtube.com/@LearnAIwithLinda) · [GitHub](https://github.com/obielin)
