# AGENTS.md

Vibe Audit：以證據把關的多模型資安測試工作台。Python 後端在 `backend/vibe_audit`，React 控制台在 `frontend/`。改動跨模組的流程或階段前讀 `docs/ARCHITECTURE.md`；改 API 或模組介面前讀 `IMPLEMENTATION.md`；審查（review）diff 前讀 `CODING_STANDARDS.md`；為新概念命名，或在程式與文件裡寫到模型回答、階段答案、保留額度、請求計畫、執行範圍等專案用語前，讀 `GLOSSARY.md`。

## 回覆語言

以正體中文、臺灣慣用語回覆。專有名詞中英並列，例如：單一來源（single source of truth）。只有非用英文不可的地方才用英文：程式碼、指令、識別碼、檔案路徑，以及提交訊息。PR、issue 與留言用正體中文，專有名詞同樣中英並列。

## 常用指令

一律在 repo 根目錄執行；catalogs、fixtures 與建置好的介面不在 Python 套件內。

```sh
python -m pip install --require-hashes -r requirements.lock.txt -r requirements.dev.lock.txt   # 固定版本並檢查雜湊；第二份是測試與 lint 工具
PYTHONPATH=backend python -m pytest tests -q -rfEs                # 逐項列出失敗、錯誤與 skip 原因；只寫 -rs 會蓋掉預設的失敗摘要
python scripts/package-release.py --manifest-only                 # 任何被追蹤的檔案變更後執行
python scripts/package-release.py --check                         # CI 會跑
python scripts/package-release.py --sbom ../vibe-audit.cdx.json   # 只產生發行用的 CycloneDX SBOM（不加參數執行時，發行 SBOM、amd64 與 arm64 的工具映像 SBOM、zip 與 SHA256SUMS 都寫到 repo 的上一層）
python scripts/package-release.py --tools-sbom ../tools.cdx.json  # 預設產生工具相依總表，另加 --tool-runtime python 或 node 產生各映像的 SBOM（由 deploy/worker/Dockerfile.tools.locked 與 deploy/worker/locks 產生；預設 amd64，加 --arch arm64 產生 arm64 的）
python scripts/redact-receipts.py --check                         # docs/ 裡的收據不得含主機或帳號名稱
python scripts/dependency-drift.py --advisories                   # 全部鎖定檔對 OSV 查安全公告（需要網路；CI 每個 PR 都跑）
python scripts/reanchor-doc-refs.py                               # 改動程式後，把 docs/ 裡被移走的行號參照對回去（pre-commit 與 CI 的 pull request 都跑 --check）
python -m ruff check backend tests scripts                        # lint（規則在 pyproject.toml）
sh scripts/contract-smoke.sh                                      # 對真實 loopback 後端跑控制台的 SSR／API 契約 smoke（CI 會跑）
sh scripts/dev-env.sh                                             # 本機重開機後重建 PostgreSQL 容器、離線 OSV 與 runtime-static.json（~/.cache/vibeaudit-dev），最後印出整合測試要的環境變數
cd frontend && npm ci --ignore-scripts --no-audit && npm run typecheck && npm test && npm run check:i18n && npm run check:messages && npm run build   # dist/ 有提交進版控，前端或它的相依改了就重建
git add -N frontend/dist && git diff --exit-code -- frontend/dist # CI：dist 必須與原始碼建置結果一致
python -m pip install --require-hashes -r requirements.mutation.lock.txt && python scripts/mutation-test.py   # 突變測試（Linux）
```

## 規則

### 檔案完整性

- `source-manifest.sha256` 記錄每個被追蹤檔案的雜湊，一律用 `package-release.py --manifest-only` 重產。這個 repo 的 `core.hooksPath` 沒設定時，`scripts/dev-env.sh` 會把它設成 `scripts/git-hooks`，commit 前由 pre-commit 跑 `--check`、換行檢查、文件測試（雙語、README 目錄樹、行號參照仍在檔案內、換行、打包紀錄，約 3 秒），以及 `reanchor-doc-refs.py --check`（行號參照有沒有跟著程式移動，對 `origin/main` 的 merge base 比；沒有 `origin/main` 時只警告）；新檔案要先 `git add` 再重產，否則不會列進去。自動產生的 PR（例如 dependabot 開的）不會重產它，所以必定在 CI 的 `frontend` job 失敗：rebase 到 `origin/main` 後重產再提交。每個 PR 都會改到 manifest 的同一段，每合併一個，其他開著的 PR 就要再 rebase、重產一次。
- `.gitattributes` 設定 `* -text`：每個檔案保留原本的換行。有的檔案是 CRLF（例如 `scripts/package-release.py`、`backend/vibe_audit/service.py`），有的是 LF（例如本檔、`backend/vibe_audit/worker_runtime.py`），shell script 一律 LF。pre-commit 以 `scripts/check-line-endings.py --staged` 擋下改變原本換行或混用 CRLF 與 LF 的檔案，`tests/test_line_endings.py` 檢查整棵樹；`catalogs/sources/` 是原樣保存的上游擷取，不檢查。
- 發行物一律由 `.github/workflows/release.yml` 在推上 `v*` tag 時建置、附上建置來源證明並建立 draft Release。tag 必須等於 pyproject.toml 的版本。
- 相依鎖定檔：`requirements.lock.txt` 是產品執行期需要的全部，剛好是 `pyproject.toml` `dependencies` 的閉包；`requirements.dev.lock.txt` 只放測試與 lint 工具（`test` extra）多出來的套件，跑測試時和前者一起裝；`tests/test_supply_chain.py` 檢查兩份的分界。三份 Python 鎖定檔（含 `requirements.mutation.lock.txt`）都用 `scripts/hash-lock.py --write` 重產（後兩份加 `--lock <檔名>`），不加 `--write` 是和 PyPI 比對；新增或升級套件後要確認它落在對的那一份。`requirements.audit.lock.txt` 是 pip-audit 與它的相依，裝進獨立 venv；CI 用它掃前兩份，有任何公告就失敗。`ci.yml` 的 advisories job 另以 `scripts/dependency-drift.py --advisories` 對全部鎖定檔（含 `frontend/package-lock.json` 與 `deploy/worker/locks`）查 OSV。修法是升級套件；暫時無法修的，pip-audit 的在 `.github/workflows/ci.yml` 以編號忽略、OSV 的在 `scripts/dependency-drift.py` 的 `ACCEPTED` 以公告 ID、生態系、套件名稱、版本登記，列明 owner、reason、expires，經 PR 審查；OSV 列有比釘選版本新的修正版時，另寫 `fix_blocked_by` 說明為什麼不能升級，否則檢查失敗。報表的修正版本以 OSV 為準；`--advisories` 不查套件庫，「Latest」欄寫 not queried。Pillow 另由 `--pillow` 獨立檢查。

### 文件

- README.md、docs/ARCHITECTURE.md、IMPLEMENTATION.md、docs/VALIDATION.md、CODING_STANDARDS.md 等說明文件為中英雙語：中文段、`---`、英文段，兩段一起改、標題數對齊，文件標題的版本號等於 pyproject.toml（`tests/test_bilingual_docs.py` 檢查）。本檔只有中文，`CLAUDE.md` 只有一行 `@AGENTS.md`，專案規則一律寫在本檔。中文使用正體中文與臺灣慣用語。
- 權威驗證在 `domain.py`、`contracts.py`、`policy.py` 與 `docs/run-input.schema.json`；文件要與它們一致。
- `reanchor-doc-refs.py` 改寫行號參照後，逐一確認新的範圍仍涵蓋同一段程式碼：它只會平移範圍，被參照的區塊變長時不會延長。它也只追蹤文件內容和 merge base 相同的參照：同一個分支裡已經改寫過的參照，之後程式再移動時，`--check` 照樣通過，要自己用 `grep` 列出這些參照逐一核對。例外是被參照的檔案從 merge base 到現在都沒改、同一行裡的參照卻改了（#333）：程式沒有移動，這種改動不是改錯，就是刻意指向別的行，所以 CI 的 `--check` 會失敗，並印出 base 時的寫法。刻意的修正要在分支上任一個 commit 訊息加 trailer `Doc-Ref-Checked: <文件路徑> <參照>`，例如 `Doc-Ref-Checked: docs/threat-model.yaml workspace_api.py:92-102`；pre-commit 執行時還看不到這個 commit 的訊息，所以只警告不擋。
- `docs/sample-report.md` 由 `python scripts/render-sample-report.py` 依 `docs/sample-report.json` 產生（中文報告、`---`、英文報告）；內容改在 `docs/sample-report.json` 或報告產生器，產生器改了就重產。
- JUnit 收據放進 docs/ 前先跑 `python scripts/redact-receipts.py`，再跑 `python scripts/summarize-validation.py`。
- `/improve-codebase-architecture` 產生的架構報告與 `/handoff` 產生的交接檔放在 repo 根目錄的 `scratch/`（已列入 `.gitignore`），因為暫存目錄（temp）關機就會清掉。

### 控制台與引擎訊息

- 改控制台的 session、權杖或 API 路由的權限前，讀 `docs/adr/`。ADR 0001 規定審查者 session 預設不能用任何路由，新增的路由要明確決定它能不能用。
- 控制台為中英雙語：每段可見文字都在使用處寫成 `t('中文','English')`，模組層級的對照表用 `frontend/src/i18n.ts` 的 `labels()`。
- 引擎自己寫的英文訊息（錯誤、執行紀錄、缺口、判定說明、示範內容）要在 `backend/vibe_audit/messages.py` 加中文；`tests/test_error_messages.py` 會找出漏掉的，控制台以 `say()` 顯示。模型、掃描器、目標與操作者的文字維持原文。
- 在 Windows 跑 `npm run check:messages` 前先設 `PYTHONUTF8=1`：它解析 Python 印出的 JSON，主控台預設的 cp950 編碼會讓解析失敗，看起來像比對不一致。

### 突變測試

- 改到 `pyproject.toml` 的 `[tool.mutmut]` 所列模組或它們的測試時，跑 `scripts/mutation-test.py --changed origin/main`（只看改動的函式）。CI 對 pull request 預設會跑改動函式的突變測試（repository variable `VIBEAUDIT_MUTATION=false` 才關閉），每週的完整執行預設關閉（`VIBEAUDIT_MUTATION=true` 才自動跑，手動 dispatch 一律跑）；本機先跑可以早點知道結果。存活的突變要補測試，真的到不了的程式才標 `# pragma: no mutate`。

## 整合測試開關

未設定時，對應的測試會 skip 並寫明原因。skip 不算驗證：docs/VALIDATION.md 只把實際執行並通過的測試記為已驗證。

| 變數 | 啟用的測試 |
|---|---|
| `VIBEAUDIT_TEST_DATABASE_URL`、`VIBEAUDIT_TEST_POSTGRES` | PostgreSQL 儲存、lease、續跑（resume）、controller 鎖與校準輪次測試 |
| `VIBEAUDIT_TEST_NODE` | TypeScript Web fixture（需要 Node 24） |
| `VIBEAUDIT_TEST_WORKER_IMAGE`、`VIBEAUDIT_INTEGRATION_IMAGE`、`VIBEAUDIT_NODE_TOOLS_IMAGE`、`VIBEAUDIT_FIXTURE_IMAGE`、`VIBEAUDIT_TEST_RUNTIME_CONFIG` | Docker worker、掃描器、工具與 fixture 整合（見 docs/DOCKER_INTEGRATION_TESTING.md） |
| `VIBEAUDIT_JUNIT_XML` | `scripts/verify-linux.sh` 寫出 JUnit 收據 |
