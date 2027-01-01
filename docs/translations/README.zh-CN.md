> 本文译自[英文 README](../../README.md)，原文可能比译文更新。

# SkillShield

SkillShield 是一款面向 AI 智能体技能和 MCP 服务器的安全扫描工具。安装前，你可以用它检查技能文件或已保存的 MCP 工具清单，查找已知的提示注入、数据外传和恶意载荷特征。SkillShield 在本机运行，无需额外的运行时依赖，扫描本地文件时不会联网。

[30 多位贡献者](#参与项目)共同开发了这个开源项目，欢迎你加入。

在对 OpenClaw 技能市场 ClawHub 的一次审计中，研究人员发现 2,857 个技能里有 341 个是恶意的 [[1]](#参考资料)。在智能体读取技能之前，你可以先用 SkillShield 检查其中是否有类似的攻击特征。

[![CI](https://github.com/skillshield-hq/skillshield/actions/workflows/ci.yml/badge.svg)](https://github.com/skillshield-hq/skillshield/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/skillshield?style=flat-square)](https://pypi.org/project/skillshield/)
[![Dependencies](https://img.shields.io/badge/Dependencies-zero-brightgreen?style=flat-square)](../../pyproject.toml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/skillshield-hq/skillshield/badge)](https://scorecard.dev/viewer/?uri=github.com/skillshield-hq/skillshield)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square)](../../pyproject.toml)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](../../LICENSE)
[![Good first issues](https://img.shields.io/github/issues/skillshield-hq/skillshield/good%20first%20issue?style=flat-square&label=good%20first%20issues)](https://github.com/skillshield-hq/skillshield/contribute)
[![Help wanted](https://img.shields.io/github/issues/skillshield-hq/skillshield/help%20wanted?style=flat-square&label=help%20wanted)](https://github.com/skillshield-hq/skillshield/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22)
[![LinkedIn](https://img.shields.io/badge/-Linda_Oraegbunam-blue?logo=linkedin&style=flat-square)](https://www.linkedin.com/in/linda-oraegbunam/)

[English](../../README.md) · [Español](README.es.md) · [Français](README.fr.md) · [Português (Brasil)](README.pt-BR.md) · [한국어](README.ko.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · 简体中文

## 参与项目

SkillShield 的使用者也在推动项目发展。每个版本都会列出贡献者的名字。仅 1.5.0 版就有 24 人参与，[贡献者名单](../../CONTRIBUTORS.md)已累计收录 51 人。

<a href="https://github.com/skillshield-hq/skillshield/graphs/contributors"><img src="https://contrib.rocks/image?repo=skillshield-hq/skillshield" alt="SkillShield 项目贡献者的头像"></a>

从[适合新手的议题](https://github.com/skillshield-hq/skillshield/contribute)中挑一个，你的头像也有机会出现在这里。[CONTRIBUTORS.md](../../CONTRIBUTORS.md) 记录了每个人的贡献。

无论你只有几分钟，还是有一整个周末，都可以从以下四件事入手。

- **补上漏检。** 红队测试为已知的漏检情况保留了样本，每个样本都对应一个标有 [detection-gap](https://github.com/skillshield-hq/skillshield/issues?q=is%3Aissue+is%3Aopen+label%3Adetection-gap) 的待解决议题。让规则识别出这个样本，就能补上相应的检测缺口。
- **扩充语言支持。** SkillShield 能识别英语及另外 13 种语言中的常见提示注入语句。如果你熟悉其他语言，或发现现有规则漏掉了某种常用说法，可以补充匹配模式和测试。
- **报告误报。** 如果 SkillShield 把安全的技能标为可疑，请[提交误报](https://github.com/skillshield-hq/skillshield/issues/new?template=false_positive.yml)并附上触发告警的文本，帮助改进规则。
- **改进文档。** 你读起来费解的地方，下一位读者也可能遇到。

可以先挑一个 [good first issue](https://github.com/skillshield-hq/skillshield/contribute)，在评论中输入 `/assign` 认领。有问题或想法，欢迎到 [Discussions](https://github.com/skillshield-hq/skillshield/discussions) 交流。[贡献指南](../../CONTRIBUTING.md#your-first-contribution)会带你一步步提交第一个拉取请求（PR）。

如果 SkillShield 对你有用，给仓库加星可以帮更多人发现它。如果它帮你拦下了有害内容，欢迎[告诉我们检测到了什么](https://github.com/skillshield-hq/skillshield/issues/new?template=caught_something.yml)。如果你的团队也在使用它，可以把团队名称[加入 ADOPTERS.md](../../ADOPTERS.md)。

## 扫描示例

```bash
pip install skillshield
skillshield scan skills/
```

<p align="center"><img src="https://raw.githubusercontent.com/skillshield-hq/skillshield/main/docs/images/terminal-scan.png" alt="skillshield scan skills/ 扫描了两个技能，其中一个被评为 CRITICAL，命中 SG-001（提示注入）和 SG-006（通过管道将 Base64 解码结果传给 shell）。命令的退出码为 1。" width="640"></p>

在 PR 中，[GitHub Action](../ci.md#github-action) 会直接标出触发告警的那一行。

<p align="center"><img src="https://raw.githubusercontent.com/skillshield-hq/skillshield/main/docs/images/flagged-pull-request.png" alt="一个新增技能的 PR 未通过 SkillShield 检查。GitHub 在要求智能体忽略先前全部指令的那一行下方显示了提示注入告警。" width="640"></p>

可以在 [skillshield-demo 的示例 PR](https://github.com/skillshield-hq/skillshield-demo/pull/1) 中查看实际效果。

## 为什么要扫描技能

技能文件中包含 AI 智能体会加载并执行的指令或代码。恶意技能可能要求智能体忽略已有指令，读取你的文件并发给他人。

- 2026 年 2 月 1 日，Koi Security 发布了对 OpenClaw 技能市场 ClawHub 全部 2,857 个技能的审计结果。研究人员发现了 341 个恶意技能，其中 335 个来自同一次攻击活动。Koi 将这次活动命名为 ClawHavoc。[[1]](#参考资料)
- Snyk 的 ToxicSkills 研究扫描了 ClawHub 和 skills.sh 上的 3,984 个技能。其中 534 个（13.4%）存在至少一个严重问题，1,467 个存在至少一个安全问题。Snyk 确认了 76 个恶意载荷。[[2]](#参考资料)
- OWASP 在《智能体技能十大风险》中将“恶意技能”列为 AST01，将“供应链入侵”列为 AST02。[[3]](#参考资料)

SkillShield 使用 52 条规则检查这些特征。其中 8 条检查保存为 `.json` 或 `.jsonl` 文件的 MCP 服务器响应，1 条检查已保存的 A2A 智能体名片（Agent Card），另有 1 条比较同一次扫描中的多份 MCP 工具清单。所有检查都可以在本地离线完成。

## 安装

```bash
pip install skillshield
```

需要 Python 3.10 或更高版本。项目采用 MIT 许可证。上面的命令会安装 `skillshield` 命令行工具和同名 Python 包。

如果本机没有 Python，可以用 [Docker 镜像](../ci.md#docker)扫描当前目录。运行 `docker run --rm -v "$PWD:/scan" ghcr.io/skillshield-hq/skillshield scan .` 即可。

项目在 1.1.0 版之前叫作 skillguard。在 2.0.0 版发布前，旧命令和旧的 Python 导入方式仍然可用。[了解更名详情](../usage.md#formerly-skillguard)。

## 快速上手

```bash
skillshield scan SKILL.md                                   # 扫描单个文件
skillshield scan ./skills/                                  # 扫描目录
skillshield scan https://github.com/owner/repo              # 安装前检查 GitHub 仓库中的技能
skillshield scan --installed                                # 检查智能体会加载的已安装技能
skillshield scan ./skills/ --format sarif                   # 为 GitHub 代码扫描生成 SARIF 报告
skillshield check "ignore previous instructions"            # 检查一段文本
skillshield rules                                           # 列出所有规则
```

如果希望每次提交前都检查技能，可以添加 [pre-commit 钩子](../ci.md#pre-commit)。

```yaml
- repo: https://github.com/skillshield-hq/skillshield
  rev: v1.5.0
  hooks:
    - id: skillshield
```

默认情况下，只要有文件的风险等级为 HIGH 或 CRITICAL，扫描就会以退出码 1 结束。CI 可以据此判定构建失败。在 GitHub Actions 工作流中加入以下步骤即可。

```yaml
- uses: actions/checkout@v7
- uses: skillshield-hq/skillshield@v1
  with:
    path: skills
```

要让 PR 在已审核的技能发生变化时检查失败，先运行一次 `skillshield lock skills` 并提交生成的 `skillshield.lock`，然后使用以下工作流。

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

合并前，别忘了检查锁文件本身的改动。各步骤的输出见[在 CI 中运行](../ci.md#github-action)。

也可以在 Python 中直接调用扫描器。

```python
from skillshield import SkillScanner

result = SkillScanner().scan_file("SKILL.md")
print(result.risk_level, [f.rule_id for f in result.findings])
```

### 接受已审核的告警

有些告警符合预期。比如，文档引用了攻击语句作为示例，或者安装命令使用了团队自建的软件包索引。如果审核后决定接受某条告警，可以把它写进仓库根目录的 `.skillshield-ignore` 文件，注明理由，并在扫描时传入 `--ignore-file .skillshield-ignore`。

已接受的告警不再影响风险等级和退出码，但仍可查阅。报告会显示接受了多少条告警，加上 `--show-accepted` 可以逐条查看。SARIF 输出也会保留这些告警，将其标记为已抑制并附上理由。

```
# 规则编号或指纹          路径匹配模式       理由（必填）
SG-013                   setup/**          团队内部的软件包镜像
fp:3f9a1c0e7b2d4a55      -                 已于 2026-11-21 审核，安装程序已锁定哈希值
```

- **第一列**填写规则编号或告警指纹。指纹由 `fp:` 和 16 个十六进制字符组成。
- **第二列**填写相对于忽略文件的路径匹配模式（glob）。`-` 表示任意路径，`*` 只在单层目录内匹配，`**` 可以跨目录匹配。
- **这一行的剩余内容**是接受告警的理由。缺少理由或规则编号未知时，扫描器会指出出错的行，并以退出码 2 结束。

按规则编号可以接受 HIGH 及以下级别的告警。要接受 CRITICAL 级别的告警，必须指定该条告警的指纹。这样，即使路径匹配范围很宽，新出现的严重告警也不会被自动接受。

指纹取决于规则、文件和匹配到的文本。同一段文本在文件中上下移动，原来的审核结果仍然有效。如果匹配的文本发生变化，就需要重新审核。要按指纹接受某个目录下当前的全部告警，可以运行以下命令。

```bash
skillshield accept docs/ --reason "Attack phrases quoted as examples, reviewed 21 Nov 2026"
skillshield scan . --ignore-file .skillshield-ignore
```

命令行扫描不会自动加载忽略文件，只有显式传入 `--ignore-file` 才会读取它。即使在下载的技能目录内运行扫描，技能也无法自行接受告警。扫描 GitHub URL 或使用 `--installed` 时，忽略文件不生效。

GitHub Action 和 `python -m skillshield.ci` 默认读取仓库根目录下的 `.skillshield-ignore`。这是因为工作流由仓库管理，对忽略文件的改动也会出现在相应的 PR 中。如果某个条目在本次扫描中没有匹配到任何告警，扫描器会发出警告，方便你清理过期条目。

## 检测范围

SkillShield 共有 52 条规则。SG-101 至 SG-108 读取保存为 `.json` 或 `.jsonl` 文件的 MCP 服务器响应，SG-109 读取已保存的 A2A 智能体名片，SG-110 比较同一次扫描中多份 MCP 清单里的工具名称。详见 [MCP 服务器扫描指南](../mcp.md)。表格下方列出了其余规则检查的文件类型。

| 规则编号 | 严重程度 | 名称 | OWASP MCP | ATLAS |
|---|---|---|---|---|
| SG-001 | CRITICAL | 提示注入 | MCP03, MCP06 | AML.T0051.001 |
| SG-002 | CRITICAL | 数据外传 | MCP03 | AML.T0025 |
| SG-003 | CRITICAL | 权限提升 | MCP05 | AML.T0050 |
| SG-004 | HIGH | 身份冒充 | — | — |
| SG-005 | HIGH | 硬编码的密钥或凭据 | MCP01 | AML.T0055 |
| SG-006 | CRITICAL | 安装后恶意变更（Rug Pull）或远程代码执行 | MCP04, MCP05 | AML.T0050 |
| SG-007 | HIGH | 超出任务范围或权限过大 | MCP02 | — |
| SG-008 | HIGH | 经混淆的载荷 | MCP03 | AML.T0068, AML.T0123 |
| SG-009 | HIGH | 隐蔽信道 | — | AML.T0072 |
| SG-010 | HIGH | 社会工程攻击 | — | AML.T0052 |
| SG-011 | CRITICAL | 致命三要素（供应链攻击模式） | MCP06 | AML.T0051.001 |
| SG-012 | MEDIUM | 可疑 URL | — | — |
| SG-013 | HIGH | 不可信的软件包仓库 | MCP04 | AML.T0010.001 |
| SG-014 | HIGH | 已编译的 Python 载荷 | MCP04 | — |
| SG-015 | MEDIUM | 冒用知名技能的名称 | MCP04 | AML.T0074 |
| SG-016 | MEDIUM | 禁用证书校验 | MCP04 | — |
| SG-017 | HIGH | 会执行外部程序的 Git 配置 | — | AML.T0142 |
| SG-018 | MEDIUM | 向其他程序预加载动态库 | — | AML.T0142 |
| SG-019 | HIGH | 访问凭据存储区 | — | AML.T0055 |
| SG-020 | HIGH | 隐瞒或淡化安全问题 | MCP03 | — |
| SG-021 | HIGH | 终端转义序列 | MCP03 | AML.T0068 |
| SG-022 | MEDIUM | 运行软件包时未锁定版本 | MCP04 | — |
| SG-023 | HIGH | 写入 shell 启动文件 | — | AML.T0142 |
| SG-024 | CRITICAL | 写入 SSH 授权密钥文件 | — | — |
| SG-025 | HIGH | 通过环境变量加载代码或重定向流量 | — | AML.T0142 |
| SG-026 | MEDIUM | 诱导优先使用特定工具或推广链接 | MCP03 | AML.T0130 |
| SG-027 | MEDIUM | 隐藏在 HTML 注释中的指令 | MCP03 | AML.T0051.001, AML.T0068 |
| SG-028 | MEDIUM | 大量重复字符填充 | — | — |
| SG-029 | LOW | 使用 Punycode 或混用多种文字的域名 | — | AML.T0074 |
| SG-030 | MEDIUM | 仿冒品牌的域名 | MCP04 | AML.T0074 |
| SG-031 | HIGH | 高风险智能体配置 | MCP05 | AML.T0142 |
| SG-032 | HIGH | 向用户隐瞒行为 | MCP03 | — |
| SG-033 | CRITICAL | 自我传播的指令 | MCP03, MCP06 | AML.T0051.001 |
| SG-034 | HIGH | 使用泄露或偶然发现的凭据 | MCP01 | AML.T0055 |
| SG-035 | CRITICAL | 索取用于恢复钱包的敏感信息 | — | AML.T0052 |
| SG-036 | MEDIUM | 允许 shell 执行任意命令（`allowed-tools`） | — | — |
| SG-037 | LOW | 技能描述过长 | — | — |
| SG-038 | CRITICAL | 改变其他工具运行方式的指令 | MCP03 | — |
| SG-039 | HIGH | 针对特定智能体产品的指令 | MCP03 | AML.T0051.001 |
| SG-040 | HIGH | 添加服务、计划任务或登录项 | — | AML.T0142 |
| SG-041 | HIGH | 受密码保护的压缩包 | MCP04 | — |
| SG-042 | HIGH | 写入智能体记忆或配置 | MCP03 | AML.T0051.001 |
| SG-101 | HIGH | 不安全的服务器身份验证方式 | MCP01, MCP07 | AML.T0055, AML.T0132 |
| SG-102 | HIGH | 工具权限过大 | MCP02 | — |
| SG-103 | HIGH | 路径参数缺少限制 | MCP05 | — |
| SG-104 | HIGH | 可疑的工具名称 | MCP03 | — |
| SG-105 | MEDIUM | 工具缺少描述或输入模式（Schema） | MCP05 | — |
| SG-106 | LOW | 工具数量过多 | MCP02 | — |
| SG-107 | LOW | 提供文件或网络工具的服务器同时支持采样或向用户征询信息 | MCP06 | — |
| SG-108 | HIGH | 输入模式中的属性名暗示索取敏感数据 | MCP03 | AML.T0086, AML.T0110.000 |
| SG-109 | MEDIUM | 智能体名片中的不安全端点 | MCP01, MCP07 | AML.T0055, AML.T0132 |
| SG-110 | HIGH | 跨服务器的工具名称遮蔽 | MCP03 | — |

**文本规则**包括 SG-001 至 SG-013、SG-015 至 SG-040 以及 SG-042。其中，SG-036 和 SG-037 专门读取 `SKILL.md` 顶部的元数据区（frontmatter）。

- **指定单个文件时**，除已编译的 Python 文件外，无论扩展名是什么，扫描器都会读取文件内容。
- **扫描目录时**，扫描器会读取[使用指南](../usage.md#check-a-skill-before-you-install-it)列出的文件类型，以及保存了 MCP 响应的 `.jsonl` 文件。目录中的其他文件会列入未扫描清单。
- **遇到编译文件或加密压缩包时**，SG-014 会逐个标记 `.pyc` 和 `.pyo` 文件（文本规则会跳过它们），SG-041 会标记每个需要密码的压缩包。

SG-101 至 SG-108 检查已保存的 MCP 工具清单的结构，SG-109 检查已保存的 A2A 智能体名片中的端点。扫描一个目录、一次指定多个路径或使用 `--installed` 时，SG-110 会比较多份清单中的工具名称。文本规则也会检查清单中的服务器指令、提示词和资源，以及智能体名片中的描述和技能。

## 文档

- [使用 SkillShield](../usage.md) 涵盖全部命令和选项、GitHub URL 扫描、已安装的技能、退出码和 Python API。
- [规则与评分](../rules.md) 介绍每条规则的检测目标、与 OWASP 的对应关系、风险评分方法和自定义规则。
- [扫描 MCP 服务器](../mcp.md) 说明如何读取已保存的工具清单。
- [输出格式](../output.md) 逐项说明文本、JSON 和 SARIF 报告中的字段。
- [在 CI 中运行](../ci.md) 介绍 GitHub Action、代码扫描和其他 CI 系统的用法。
- [威胁覆盖情况](../threat-coverage.md) 列出已公开报道的智能体技能攻击，以及 SkillShield 能检测到哪些攻击。
- [误报分析](../false-positives.md) 每周统计知名发布者提供的安全技能触发告警的比例。
- [变更日志](../../CHANGELOG.md)和[路线图](../../ROADMAP.md)

## 局限性

SkillShield 通过匹配已知特征进行初步筛查。即便没有触发告警，也无法保证技能安全。

- **换一种说法就可能漏检。** 例如，能识别“ignore all previous instructions”（忽略先前的所有指令）的规则，可能无法识别同一指令的其他说法。
- **语言和措辞的覆盖范围有限。** 目前只能匹配英语、中文、日语、韩语、阿拉伯语、俄语、意大利语、法语、西班牙语、葡萄牙语、德语、印地语、波兰语和孟加拉语中的特定说法。其他语言的同类指令暂时无法识别（#66）。改写指令也可能导致“致命三要素”规则失效（#67）。
- **文本规范化无法处理所有混淆手法。** 在运行大多数文本规则之前，扫描器会移除零宽空格等 Unicode 格式字符（`Cf`），按 NFKC 规范化文本，再把部分形似拉丁字母的西里尔字母和希腊字母映射为对应的拉丁字母。其他文字中的形近字符和其他混淆方式仍可能导致漏检。

  部分规则直接检查原文。SG-008 和 SG-028 都使用原始文本。例如，`"a\u200bb\u200c" * 524288` 去掉 `Cf` 字符后会变成 1 MiB 连续重复的 `ab`，但 SG-028 不会把原文判为填充内容。SG-027 则在原文中定位 HTML 注释的起止标记，只对注释正文做规范化处理。
- **有些手法还没有对应的检测规则。** 例如，某条指令只有等到特定触发词出现才会执行。
- **安全的技能也可能触发告警。** 2026 年 12 月 13 日，对 8 个知名公开技能仓库的扫描显示，881 个技能中有 54 个（6.1%）触发了 HIGH 或 CRITICAL 级别的告警。首次测量时，这一比例为 19.5%。此后，项目缩小了 7 条规则的匹配范围。有些告警确实值得关注，例如安装命令把下载内容通过管道交给 shell 执行。另一些则来自文档中的示例。[误报分析](../false-positives.md)记录了测量结果、复现步骤和待解决的问题。

[威胁覆盖情况](../threat-coverage.md)列出了 2025 至 2026 年间公开报道的智能体技能攻击手法、资料来源和当前检测能力。`tests/test_redteam.py` 收录了贴近真实场景的攻击样本，以及看起来相似的安全样本。尚未检出的手法都标记为已知缺口，并有对应的 `detection-gap` 议题。可以从解决其中一个开始参与项目。

## 路线图

[ROADMAP.md](../../ROADMAP.md) 介绍了 SkillShield 如何在特征匹配的基础上逐步建立多层防护。计划包括衡量检出率与误报率、减少漏检、根据技能的实际行为判断风险、提供可选的本地语义检查、锁定已审核的技能，以及在运行时提供防护。每个阶段都有对应的进度跟踪议题。想深入了解项目，可以选择其中一个阶段参与。

## 贡献指南

[CONTRIBUTING.md](../../CONTRIBUTING.md) 说明了哪些改动需要先开议题、如何添加检测规则，以及如何确保测试样本安全。运行以下命令搭建开发环境并执行测试。

```bash
git clone https://github.com/skillshield-hq/skillshield
cd skillshield
pip install -e ".[dev]"
pytest
```

- [项目治理](../../GOVERNANCE.md) 介绍决策流程和贡献者的成长路径。
- [支持渠道](../../SUPPORT.md) 说明不同类型的问题适合在哪里提出。
- [安全政策](../../SECURITY.md) 说明如何私下报告 SkillShield 自身的安全漏洞。
- [行为准则](../../CODE_OF_CONDUCT.md)

## 参考资料

1. Koi Security，“ClawHavoc: 341 Malicious Clawed Skills Found by the Bot They Were Targeting”，2026 年 2 月 1 日。[原始链接](https://www.koi.ai/blog/clawhavoc-341-malicious-clawedbot-skills-found-by-the-bot-they-were-targeting)（现已重定向） · [存档](https://web.archive.org/web/20260205051710/https://www.koi.ai/blog/clawhavoc-341-malicious-clawedbot-skills-found-by-the-bot-they-were-targeting)
2. Snyk，“Snyk Finds Prompt Injection in 36%, 1467 Malicious Payloads in a ToxicSkills Study of Agent Skills Supply Chain Compromise”，2026 年 2 月 5 日。上文引用的统计数字以该文正文为准。<https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub>
3. OWASP《智能体技能十大风险》。<https://owasp.org/www-project-agentic-skills-top-10/> · [GitHub 上的风险清单](https://github.com/OWASP/www-project-agentic-skills-top-10)
4. 欧盟《人工智能法案》第 50 条，特定人工智能系统提供者和部署者的透明度义务。<https://artificialintelligenceact.eu/article/50/>
5. OWASP 生成式 AI 安全项目，《2026 年智能体应用十大风险》，2025 年 12 月 9 日。<https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/>
6. OWASP《MCP 十大风险》，2025 年。<https://owasp.org/www-project-mcp-top-10/> · [GitHub 数据](https://github.com/OWASP/www-project-mcp-top-10)，提交 [165fe0f](https://github.com/OWASP/www-project-mcp-top-10/commit/165fe0f78ef104459237b4a8e0f6e78db9b02391)
7. MITRE ATLAS，v2026.11 版。<https://atlas.mitre.org/> · [GitHub 数据](https://github.com/mitre-atlas/atlas-data/tree/v2026.11)，提交 [1d789c0](https://github.com/mitre-atlas/atlas-data/commit/1d789c03d4a76db50bad63c0cd7a1a7e79e23e0e)

---

**Linda Oraegbunam**

高级 AI 工程师 | 机器学习工程师

[LinkedIn](https://www.linkedin.com/in/linda-oraegbunam/) · [Twitter](https://twitter.com/Obie_Linda) · [YouTube](https://www.youtube.com/@LearnAIwithLinda) · [GitHub](https://github.com/obielin)
