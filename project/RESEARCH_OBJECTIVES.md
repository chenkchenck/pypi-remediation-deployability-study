# Research Objectives

## Working title
From Declared Fixes to Installable Remediation: An Empirical Study of Remediation Deployability in PyPI Advisories.

Chinese working title:《从声明修复到实际可安装：PyPI漏洞公告修复目标的可部署性实证研究》

This is provisional and must not be treated as final until systematic related-work review and pilot evidence support it.

## Core question
When an OSV PyPI advisory declares a fixed version, to what extent can that target be resolved, retrieved, installed, or built under explicitly specified Python/platform conditions?

## Proposed research questions (provisional)
- RQ1: How many OSV PyPI records contain an explicit, extractable `fixed` event in an `ECOSYSTEM` range?
- RQ2: Does each declared target release exist in PyPI at the collection time, and what artifact/yanked/`requires-python` metadata does it expose?
- RQ3: How often do static registry metadata and actual pip resolver/download/install/build outcomes disagree in defined environments?
- RQ4: Which observable properties are associated with deployment failures in the tested environment matrix?

RQ4 is associational unless a design supports causal identification.

## Operational layers
1. Advisory declaration.
2. Registry release existence.
3. Artifact availability and metadata.
4. Resolver compatibility.
5. Artifact acquisition.
6. Wheel installation and/or sdist build/install.

Do not collapse these into one binary label.

## Essential semantic rules
- Only explicit `fixed` events in `affected[].ranges[]` with `type == ECOSYSTEM` are candidate fix targets.
- `last_affected` is not a fixed version; `limit` is not automatically a fixed version.
- `affected[].versions` is an affected-version list, not a fix-target list.
- Use PEP 440 semantics for PyPI versions.
- A release without a wheel may still be installable from an sdist.
- Yanked does not mean impossible to install when explicitly pinned.
- Project-level and file-level `requires-python` metadata must remain distinguishable.
- HTTP 404, rate limiting, transient network failures, invalid responses, and parsing failures must be separate states.
- Current registry metadata does not reconstruct historical registry state.

## Potential contribution (not yet proven)
A layered empirical evaluation of declared PyPI remediation targets, including actual pip resolver, artifact acquisition, wheel installation, and source-build outcomes across a pre-specified environment matrix, with traceable provenance and explicit unknown/error states.

This is a hypothesis about contribution, not a novelty claim. It must be tested against the closest prior work.
