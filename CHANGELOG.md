# 變更紀錄

本檔的格式依循 Keep a Changelog，版本編號遵循語意化版本（Semantic Versioning）。

## [0.2.1] - 2026-11-29

### 新增
- 以證據把關的多模型資安測試工作台首個公開版本：指揮官協調多個獨立審查模型，從白箱審查、威脅建模到威脅導向驗證，每個結論都連回證據。
- React 控制台（中英雙語）、以能力租約（lease）隔離的受限工作容器，以及離線合成示範流程。

### 安全性
- 工作容器以獨立監督程式管理生命週期；目標憑證只進監督程式，不進工作任務檔；證據檔與工作目錄採owner-only 權限。

---

# Changelog

This file follows Keep a Changelog, and version numbers follow Semantic Versioning.

## [0.2.1] - 2026-11-29

### Added
- First public release of the evidence-gated multi-model security testing workbench: a commander coordinates several independent reviewer models, from white-box review through threat modeling to threat-driven verification, with every conclusion linked back to evidence.
- A bilingual React console, bounded worker containers isolated by capability leases, and an offline synthetic demo flow.

### Security
- Worker containers are driven through an independent supervisor; target credentials reach only the supervisor, never the worker task file; evidence files and work directories use owner-only permissions.
