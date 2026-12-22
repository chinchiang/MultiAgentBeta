# Phase 2.5 已知安全風險清理與發布驗收

**2026-12-22 判定：阻擋發行。** 合併程式碼不會發布產品。歷史整合收據對應當時的映像。新版本仍需完成下列驗收。

## 公告與責任

[逐筆清單](phase-2-5-advisories.csv)以 Trivy 公告 ID 去重。箭頭後為掃描器列出的修補候選。P0 是重大，P1 是已有修補版本的高風險，P2 是未列修補版本的高風險。全部阻擋發行。責任依維護角色分派，發行維護者複核。

| 負責角色 | 原始 119 筆 | 目前 amd64 | 行動 |
|---|---|---|---|
| platform 平台 | P0 兩筆、P2 33 筆 | P2 15 筆 | 每週核對 Debian 公告及映像摘要 |
| scanner 掃描器整合 | P1 60 筆、P2 兩筆 | P1 42 筆 | 追蹤新版或經審查的可重現 Go 建置 |
| tools 工具映像 | P1 22 筆 | 0 筆 | npm 僅建置時掛載，另追蹤 Pillow |

同一資料庫重掃，原始 63 筆未再命中，56 筆仍在，OSV-Scanner 2.8.0 新增 CVE-2026-97050。未再命中僅指離開 HIGH／CRITICAL 清單。Gitleaks 8.30.1 與 OSV-Scanner 分別有 41 和 5 次內嵌 Go 套件命中，包含重複 ID。OSV 的 Go 1.27.3 需更新至至少 1.27.5。兩者需替換整個執行檔。

- CVE-2025-7458 涉及 SQLite 3.39.2 至 3.41.1，需能執行任意 SQL。舊工具映像實測 3.40.1，未證實不受信任輸入能控制 SQL。改用 Debian 13 後實測 3.46.1。
- CVE-2023-45853 涉及 MiniZip 寫入功能。舊映像僅確認有 zlib1g，套件清單、Python 模組及 /usr 檔名檢查未見 MiniZip，無法排除靜態內嵌。新映像使用 zlib 1.3.1，兩筆重大公告均未再命中，未設定豁免。
- Pillow 13.0.0 的 GHSA-rr9w-vmjp-9cg9（CVE-2026-137940）由 PyPI 另行追蹤，未列修補版。CI 與週報執行 `python scripts/dependency-drift.py --pillow`。修補後更新工具鎖定檔與雜湊，重建並複查。

## 發行路徑與證據

```mermaid
flowchart LR
  T["v* 標籤"] --> C["CI · OSV 與 Pillow"]
  T --> I["四種映像 × amd64 / arm64"]
  T --> E["唯讀檢查 release 環境"]
  T --> J["Docker 整合"]
  C & I & E & J --> B["唯讀建置與 SHA256SUMS"]
  B --> R["release 環境 · 核對檔案與摘要"]
  R --> D["來源證明與草稿"]
  D --> P["人工發布"]
```

本機 Trivy 0.77.0 資料庫更新時間為 2026-12-21 19:15 UTC。amd64 的 worker、tools、Gitleaks、OSV 依序為 51、51、92、56 次 HIGH，無重大命中，工具清單無缺件。arm64 僅驗證兩個掃描器映像，分別 92、56 次 HIGH。使用相同摘要的 Docker Hub 基底及簽章驗證的 Debian 套件庫，正式 ECR 和快照建置待驗。合成離線資料驗證新版路徑，不涵蓋完整資料庫。

[PR #204 初次驗收](https://github.com/chinchiang/MultiAgentBeta/actions/runs/50943856704)的 amd64 正式建置重現上述數量。arm64 建置未完成。[OSV 檢查](https://github.com/chinchiang/MultiAgentBeta/actions/runs/50943856633/job/157266365210)核對原始 1,123 筆，唯一命中為 Pillow。這些結果早於下列原生套件修正。

PyPI 的 base2048 0.1.3 缺少 Linux arm64 wheel，原始碼要求的 PyO3 0.17 系列涉及 GHSA-36hh-v3qg-5jq4 等公告。兩種架構均從已核對 SHA-256 的來源建置 `0.1.3+vibeaudit.1`，調整 Python 繫結至 PyO3 0.29.0。編解碼器維持原樣。工具 SBOM 記錄本機版本與來源雜湊，建置用 Rust、Cargo.lock 和 maturin 請見 `deploy/worker/Dockerfile.tools.locked` 與 `deploy/worker/base2048/`。

[PR #204 最後一次映像稽核](https://github.com/chinchiang/MultiAgentBeta/actions/runs/50945638587)已完成兩個架構的正式建置。逐一核對八份 Trivy 產物，各架構的 worker、tools、Gitleaks、OSV 分別有 51、51、92、56 次 HIGH，CRITICAL 均為 0。兩個架構各自去重的 57 個 ID 均與表中 amd64 的 P1、P2 集合相同。CSV 的 arm64 欄僅保留當時兩個掃描器的紀錄。新稽核另附 advisory-diff.json，比較四個映像與這份固定基準。任一 HIGH 或 CRITICAL 仍阻擋發行。

[主線整合](https://github.com/chinchiang/MultiAgentBeta/actions/runs/50947725830)在 4d7dcd8 通過 2,266 項，略過一項 Windows 專屬測試。此提交的 OSV 本機重查涵蓋 1,164 筆，僅命中 Pillow。2026-12-22 已建立僅限 v* 標籤的 release 環境，禁止管理員略過。已設定兩名審查者，由發起者以外的一人核准。新版標籤必須重新通過完整公告檢查、兩架構稽核、環境檢查與同一提交的整合工作。

---

# Phase 2.5 security remediation and release acceptance

**Release blocked on 2026-12-22.** Merging does not publish a release. Historical integration receipts cover earlier images. The new build still needs the checks below.

## Advisories and owners

The [register](phase-2-5-advisories.csv) groups Trivy matches by advisory ID. Arrows show candidate fixes. P0 means critical, P1 high with a listed fix and P2 high without one. All block release. Maintainer roles own remediation and the release maintainer reviews it.

| Owner | Original 119 | Current amd64 | Action |
|---|---|---|---|
| platform | 2 P0, 33 P2 | 15 P2 | Review Debian advisories and digests weekly |
| scanner | 60 P1, 2 P2 | 42 P1 | Track upstream releases or reviewed reproducible Go builds |
| tools | 22 P1 | 0 | Mount npm only during builds and track Pillow separately |

On the same database, 63 original IDs left the HIGH/CRITICAL list, 56 remain and OSV-Scanner 2.8.0 adds CVE-2026-97050. Gitleaks 8.30.1 and OSV-Scanner have 41 and 5 embedded Go package matches including shared IDs. OSV needs Go 1.27.5 or later in place of 1.27.3. Both require replacement binaries.

- CVE-2025-7458 affects SQLite 3.39.2 through 3.41.1 and requires arbitrary SQL execution. The old tools image loaded 3.40.1. Untrusted control over SQL was unconfirmed. Debian 13 now loads 3.46.1.
- CVE-2023-45853 concerns MiniZip writes. The old image contained zlib1g. Inventory, Python module and /usr filename checks found no MiniZip but cannot exclude static embedding. The new image uses zlib 1.3.1. Neither critical ID recurred. No exceptions were added.
- PyPI separately lists GHSA-rr9w-vmjp-9cg9 (CVE-2026-137940) for Pillow 13.0.0 with no fix. CI and weekly checks run `python scripts/dependency-drift.py --pillow`. Update the tool lock and hashes, rebuild and rescan when fixed.

## Release path and evidence

```mermaid
flowchart LR
  T["v* tag"] --> C["CI · OSV and Pillow"]
  T --> I["Four images × amd64 / arm64"]
  T --> E["Read-only release environment check"]
  T --> J["Docker integration"]
  C & I & E & J --> B["Read-only build and SHA256SUMS"]
  B --> R["release environment · verify files and hashes"]
  R --> D["Attest provenance and draft"]
  D --> P["Manual publication"]
```

Local Trivy 0.77.0 used the database updated at 19:15 UTC on 2026-12-21. The amd64 worker, tools, Gitleaks and OSV images had 51, 51, 92 and 56 HIGH matches respectively, zero critical matches and no missing declared tool packages. Only scanner images were checked on arm64, with 92 and 56 HIGH matches. Local builds used the same base digests on Docker Hub and signed Debian repositories. ECR and snapshot builds remain unverified. A synthetic offline check covered the new layout only.

[Initial PR #204 acceptance](https://github.com/chinchiang/MultiAgentBeta/actions/runs/50943856704) reproduced the amd64 counts using the official build. The arm64 build failed. [OSV](https://github.com/chinchiang/MultiAgentBeta/actions/runs/50943856633/job/157266365210) checked the original 1,123 pins and found only Pillow. These results predate the native package change below.

PyPI provides no Linux arm64 wheel for base2048 0.1.3. Its source requests PyO3 0.17, affected by GHSA-36hh-v3qg-5jq4 among other advisories. Both architectures build `0.1.3+vibeaudit.1` from the SHA-256 verified source, updating the Python binding to PyO3 0.29.0 and leaving the codec intact. The tool SBOM records the local version and source hash. See `deploy/worker/Dockerfile.tools.locked` and `deploy/worker/base2048/` for the Rust toolchain, Cargo.lock and maturin.

[The final PR #204 image audit](https://github.com/chinchiang/MultiAgentBeta/actions/runs/50945638587) completed both official builds. Across eight Trivy reports each architecture recorded 51, 51, 92 and 56 HIGH matches for worker, tools, Gitleaks and OSV respectively, with zero CRITICAL. Both sets of 57 distinct IDs exactly matched the amd64 P1 and P2 register. The historical arm64 column covers scanners only. New audits include advisory-diff.json comparing all four images with this fixed baseline. Every HIGH or CRITICAL still blocks release.

[Main integration](https://github.com/chinchiang/MultiAgentBeta/actions/runs/50947725830) at 4d7dcd8 passed 2,266 tests with one Windows-only skip. A local OSV recheck of 1,164 pins flagged only Pillow. The release environment created on 2026-12-22 permits only v* tags and disables admin bypass. One of two eligible reviewers must approve independently of the initiator. New tags must pass full advisory checks, both image audits, environment checks and integration at the same commit.
