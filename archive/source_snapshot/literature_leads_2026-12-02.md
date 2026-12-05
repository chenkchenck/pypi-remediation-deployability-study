# 文献与官方资料线索（截至2026-12-02的阶段记录）

> 本表是接续研究用的线索清单，不等同于已完成30篇系统综述。提交论文前必须重新打开原文，核对作者、版本、同行评审状态、出版信息和研究细节。

## A线官方资料

1. OSV Schema：<https://github.com/ossf/osv-schema/blob/main/docs/schema.md>
2. OSV Data Quality / high-quality records：<https://google.github.io/osv.dev/data_quality.html>
3. OSV PyPI数据ZIP：<https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip>
4. OSV API记录示例：<https://api.osv.dev/v1/vulns/PYSEC-2026-2027>
5. PyPI JSON API：<https://docs.pypi.org/api/json/>
6. PEP 440：<https://peps.python.org/pep-0440/>
7. Python packaging version specifiers：<https://packaging.python.org/en/latest/specifications/version-specifiers/>

## A线近邻线索

- 2026-04-22 arXiv预印本：*A Ground-Truth-Based Evaluation of Vulnerability Detection Across Multiple Ecosystems*。阶段判断：基于OSV构造跨生态具体版本映射并比较漏洞检测工具，说明“OSV版本解析+scanner评测”已有直接近邻。预印本状态须在引用时复核。
- 2026-11：*Historical Vulnerability Advisory-Rule Changes and Controlled Dependency-Scanner Responses: PyPI, NPM, and Maven*。阶段判断：与历史公告规则变化影响scanner匹配的主题高度相邻；出版质量、数据和方法需进一步审查，不能仅凭摘要接受其结论。
- Waterloo thesis：*An Empirical Study of Transitive Vulnerability Exposure in PyPI*（2026）。阶段判断：PyPI传递依赖暴露、历史依赖图与pip resolver已有相关研究。
- OSV官方数据质量指南：记录质量规则已较成熟，且指南提到记录易腐性/持续重新验证问题；这不是本项目创新性证明。

## B线近邻线索

- *Modularity Trumps Invariance for Compositional Robustness*（2023）：复合/组合鲁棒性相关。
- *Where are we with calibration under dataset shift in image classification?*（TMLR，2025）：分布偏移下图像分类校准的系统分析。
- *Selective Classification Under Distribution Shifts*（2024）：分布偏移下选择性分类。
- *Blind confusion of classification networks: A black box evaluation under common and structured image corruptions*（Neurocomputing，2026）：腐蚀条件下分类网络行为与置信度相关评估。
- *Regime-Dependent Post Hoc Uncertainty in Lightweight Image Classification*（IEEE CCAI，2026）：轻量图像分类后验不确定性相关比较。
- CIFAR-10-C官方数据入口：<https://zenodo.org/records/2535967>（具体版本、许可、文件完整性需下载前核对）。

## 下一轮系统检索关键词

A线：
- vulnerability advisory remediation deployability
- PyPI fixed version installability
- Python package yanked release resolver
- requires-python compatibility vulnerability remediation
- package registry artifact availability security advisory
- OSV advisory data quality longitudinal
- vulnerability advisory perishability

B线：
- selective risk under compositional corruption
- risk calibration under covariate shift image classification
- coverage guarantees corruption shift
- compositional image corruption uncertainty estimation
- confidence ranking stability under image corruption
- selective prediction under compound distribution shift

## 必须完成的文献矩阵

目标至少30篇高相关文献，按A/B分别整理，另列交叉方法论文。必须阅读原文或足以支持方法细节的全文/官方材料；搜索摘要只用于发现线索，不能支持强创新性结论。
