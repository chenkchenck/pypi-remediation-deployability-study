# A线：PyPI漏洞公告修复目标的可部署性实证研究

## 1. 研究定位

### 工作题目

《从声明修复到实际可安装：PyPI漏洞公告修复目标的可部署性实证研究》

英文：From Declared Fixes to Installable Remediation: An Empirical Study of Remediation Deployability in PyPI Advisories.

### 核心问题

漏洞公告声明某版本为修复版本，只能说明公告数据提供了一个修复边界；这不自动意味着该版本在不同Python版本、操作系统、CPU平台和包管理器条件下均能被解析、下载、安装或构建。

本研究拟把修复可用性拆分为不同层次：
1. Advisory declaration：公告是否存在明确fixed边界。
2. Registry existence：该项目/版本在PyPI是否存在。
3. Artifact availability：是否有可用发布文件，文件类型和yanked状态如何。
4. Resolver compatibility：指定Python/平台下pip是否能解析该目标。
5. Artifact acquisition：制品是否成功下载。
6. Installation/build：wheel安装是否成功；sdist构建是否成功。

不能把这些层次混为一个二元标签。

## 2. 研究问题（待验证）

- RQ1：OSV PyPI公告中有多少记录提供了可明确提取的ECOSYSTEM fixed版本边界？不同公告类型/时间段的覆盖情况如何？
- RQ2：声明的fixed版本在当前PyPI Registry中是否存在？发布文件类型、yanked状态、requires-python如何分布？
- RQ3：静态元数据所暗示的可用性与指定Python/平台下pip真实解析、下载和安装结果之间存在多大差异？
- RQ4：哪些因素与修复目标在特定环境中无法直接部署相关？（如Python版本约束、wheel覆盖、sdist构建要求、yanked、平台标签等）

以上是研究问题草案。RQ4应避免因果措辞，除非设计了可识别因果效应的实验。

## 3. 数据来源

### OSV

- 官方Schema：https://github.com/ossf/osv-schema/blob/main/docs/schema.md
- 官方数据质量指南：https://google.github.io/osv.dev/data_quality.html
- PyPI全量数据ZIP（本项目代码使用）：https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip
- OSV API记录示例：https://api.osv.dev/v1/vulns/PYSEC-2026-2027

### PyPI

- JSON API文档：https://docs.pypi.org/api/json/
- 版本规范（PEP 440）：https://peps.python.org/pep-0440/
- Python packaging版本说明：https://packaging.python.org/en/latest/specifications/version-specifiers/

### 必须记录的数据

OSV记录：id、modified、published、withdrawn、affected、package.ecosystem、package.name、ranges.type、ranges.events、versions、references、database_specific。

PyPI版本：project、version、info.requires_python、urls.filename、packagetype、python_version、yanked、yanked_reason、digests.sha256、upload_time_iso_8601、size、url。

环境验证：OS、架构、Python版本、pip版本、resolver参数、命令、退出码、stdout/stderr、耗时、下载哈希、安装结果、构建结果。

## 4. 语义与边界规则

- 仅把OSV `affected[].ranges[]`中`type == ECOSYSTEM`的显式`fixed`事件提取为修复目标。
- `last_affected`是最后一个受影响版本，不是修复版本；不可直接改写成fixed。
- `limit`不是fixed；必须保留并人工审查其语义。
- `affected[].versions`表示受影响版本，不是修复版本清单。
- OSV受影响判断可由`versions`或`ranges`表达，不能要求两者完全相等。
- PyPI版本语义遵循PEP 440；不能将SemVer逻辑套用到PyPI。
- 项目名规范化可用于匹配，但必须保留原始名称用于审计。
- 一个release有sdist但没有wheel，不代表不可安装；它可能依赖本地编译工具链构建。
- yanked并非绝对不可安装；应记录pip默认解析与显式固定版本的不同表现。
- `requires-python`既可能在项目级元数据，也可能在单个文件元数据中；两者应分别保留，不要未经验证就合并。
- HTTP 404与网络超时/429/5xx/JSON解析失败必须区分。只有明确的404可记作查询时未找到；请求失败应记作unknown/check_error。
- 当前状态查询不是历史状态重建；如果研究历史变化，需要有历史快照或仓库提交记录。

## 5. v0.1原型现状

代码文件：`../04_工具与代码/audit.py`

已实现：
- 下载或读取OSV PyPI全量ZIP；
- 遍历JSON记录；
- 提取PyPI生态的ECOSYSTEM范围中的显式fixed事件；
- 按规范化项目名和fixed版本去重；
- 查询PyPI JSON API指定项目/版本；
- 汇总文件数量、wheel/sdist数量、yanked、requires-python、文件名；
- 输出CSV和JSON；
- 将请求错误记录为check_error，404记录为not_found。

原型测试文件：`../04_工具与代码/test_parser.py`。原型README报告4项测试通过。

当前未完成：
- 尚无成功下载并归档全量OSV数据的证据；
- 尚无批量PyPI API实测结果；
- 尚无数据快照和原始响应归档机制；
- 尚无真实pip resolver/download/install/build环境验证；
- 尚无正式人工核验集；
- 尚无统计分析结果。

## 6. v0.1代码审查风险（下一轮必须处理）

1. `USER_AGENT`中的联系信息目前是`contact: not-provided`，正式批量采集前应替换为有效项目主页或联系邮箱（经用户确认后填写），并遵守服务条款。
2. `inspect_release`优先读取`data["urls"]`，为空时回退`releases[version]`；需检查API响应结构差异和空文件版本的语义。
3. `all_files_yanked`在无文件时返回`no_files`，应使用显式枚举状态，避免CSV混合布尔值和字符串。
4. 版本规范化目前只对项目名规范化，未用`packaging.version.Version`验证fixed版本字符串；需增加PEP 440解析状态，但不可因解析失败就自动判定公告错误。
5. 目前未将PyPI原始JSON保存到磁盘，无法独立复核API响应。
6. 没有run manifest、请求时间戳、数据快照哈希、工具版本、Python/pip版本记录。
7. `--limit-records`按ZIP遍历顺序截断，不是随机或分层样本；不能把smoke test样本用于总体推断。
8. `--limit-targets`截断可能导致记录顺序偏差；正式抽样应先构造完整frame，再按预先声明的规则抽样。
9. 对同一OSV记录中多个受影响区间，当前按package+fixed_version去重，可能丢失区间级上下文；正式数据模型应保留source range和事件索引。
10. 目前只查fixed目标版本本身，不检查公告中修复边界是否与PyPI实际release历史和安装约束一致。
11. 请求速率、429退避、并发策略和缓存策略需在批量运行前审查。
12. 对HTTP 404应保存查询时间和完整请求上下文；它只能说明该时间点该endpoint返回404，不应直接证明历史上从未存在。

## 7. v0.2设计

### 模块A：数据摄取与可追溯性

- 下载OSV ZIP到`data/raw/osv/`。
- 保存下载时间、URL、HTTP headers、文件大小、SHA-256。
- 保存每条OSV原始JSON及其SHA-256。
- 生成`run_manifest.json`，包括git commit/代码版本、Python版本、依赖版本、操作系统、采集时间、OSV快照哈希。

### 模块B：规范化数据模型

建议每个修复目标一行，字段至少包括：
`osv_id, modified, published, package_original, package_canonical, ecosystem, range_type, range_index, event_index, fixed_version_raw, fixed_version_pep440_valid, references, extraction_status`。

不得丢弃原始字符串。

### 模块C：PyPI元数据

- 缓存原始响应JSON；
- 记录请求URL、HTTP状态、时间、响应哈希；
- 对每个文件保留独立记录，而不只聚合成字符串；
- 文件层字段包括filename、packagetype、python_version、requires_python、yanked、yanked_reason、sha256、upload_time、size。

### 模块D：隔离环境验证器

在独立临时环境或容器中运行；固定pip版本和参数。每种环境单独记录：
1. resolver：是否解析成功；
2. download：是否下载成功；
3. wheel install：wheel是否安装成功；
4. sdist build：源码包是否能构建；
5. final install：最终安装是否成功。

建议首轮环境矩阵：Python 3.9、3.11、3.13 × Linux x86_64。正式矩阵需依据项目目标和平台覆盖情况调整。不可把单一Linux环境结果推广到所有平台。

### 模块E：错误分类

至少区分：`not_found`、`http_rate_limited`、`network_error`、`invalid_response`、`resolver_conflict`、`python_version_incompatible`、`no_compatible_wheel`、`sdist_build_failed`、`download_failed`、`install_failed`、`success`、`not_tested`。

错误类别需由可复现日志和明确规则判定，不应只靠自由文本异常消息。

## 8. 首轮实验建议

阶段一：先从公开OSV PyPI快照构建完整候选清单，报告所有记录数量、含PyPI affected条目数量、含ECOSYSTEM范围数量、含显式fixed事件数量、版本列表-only数量、无法解析/缺失字段数量。

阶段二：从候选清单中预先声明抽样规则，建议先抽100–200个修复目标做smoke/pilot，不将其直接当作最终代表性样本。按年份、包、修复目标数量、文件类型/项目类型等做分层考虑；人工核验20–30个并记录分歧。

阶段三：在Linux x86_64上先运行Python 3.9/3.11/3.13环境矩阵。需要特别注意Python 3.9可能已进入不同支持阶段，测试它的目的应明确为历史/较旧运行时兼容性，而非代表所有用户。

阶段四：根据错误类型和样本量决定是否扩展到Windows/macOS、ARM或其他环境。

## 9. 统计分析计划

描述性统计：
- fixed目标在PyPI查询时点的存在比例；
- 有文件/无文件比例；
- wheel/sdist分布；
- yanked比例；
- requires-python约束分布；
- 各目标Python环境下resolver/download/install/build成功比例。

分层分析：按Python版本、项目、年份、文件类型、requires-python约束等分层。对同一修复目标在不同环境的结果采用配对分析。

不确定性：报告分母、缺失值和失败请求；对比例给出置信区间；若抽样并非概率样本，应限制总体推断。

人工核验：预先写出核验规则，双人核验若可行；若只有用户单人核验，明确标注单人核验并记录理由，不虚构一致性系数。

## 10. 近邻研究与新颖性风险

已知近邻包括：
- 2026年跨生态漏洞检测ground-truth研究：由OSV数据构建具体版本映射并评估工具。
- 2026年关于历史漏洞公告规则变化与扫描器响应的研究：研究公告规则变化如何改变扫描器匹配结果。
- 关于PyPI传递依赖漏洞暴露的实证研究：通过历史依赖图和pip resolver分析暴露窗口。
- OSV官方数据质量指南：已有公告质量和数据规范框架，并提及记录易腐性问题。

因此本研究不能声称“首次审计OSV”“首次研究漏洞公告变化”“首次研究PyPI漏洞版本匹配”。潜在差异点只能是：对公告声明的修复目标进行跨运行时/平台的真实resolver、制品获取、wheel安装和sdist构建分层验证，并量化静态元数据与真实部署结果的差距。这个差异是否足够新颖仍需系统检索和实证证明。

## 11. A线下一步清单

- [ ] 完成v0.1代码审查修正和扩展单元测试。
- [ ] 成功下载OSV PyPI ZIP并保存SHA-256、时间戳、文件大小。
- [ ] 生成全量候选frame及纳入/排除流程统计。
- [ ] 建立PyPI响应缓存和逐文件元数据表。
- [ ] 实现run manifest。
- [ ] 实现隔离环境resolver/download/install/build验证器。
- [ ] 对小样本执行端到端测试并保存日志。
- [ ] 制定抽样与人工核验协议。
- [ ] 取得第一批真实实验结果后，再决定最终RQ与论文标题。
