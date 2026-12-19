# 變更紀錄

本檔的格式依循 Keep a Changelog，版本編號遵循語意化版本（Semantic Versioning）。

## [未發佈]

### 新增
- 發行改由 CI 建置並附建置來源證明：`.github/workflows/release.yml` 在推上 `v*` tag 時檢查 tag 與版本一致、控制台建置結果與提交的 `dist/` 相同、`source-manifest.sha256` 與樹一致，再打包 zip、兩份 SBOM 與 `SHA256SUMS`，以 `actions/attest-build-provenance` 產生 Sigstore 簽署的 SLSA build provenance，建立 draft Release。下載後可用 `sha256sum -c` 與 `gh attestation verify` 驗證（見 SECURITY.md）。
- 工具映像的 CycloneDX 1.6 SBOM：`scripts/package-release.py --tools-sbom PATH`，打包時也放進 zip（`tools-sbom.cdx.json`）與 zip 旁邊。內容由 `Dockerfile.tools.locked` 與 `deploy/worker/locks` 產生：兩份 Python 鎖定檔的每個釘選（附 sha256）、npm 鎖定檔中 Linux 上會安裝的每個套件（附 sha512；限定其他作業系統的不列，CPU 與 libc 的變體都列）、釘版的 apt 套件與基底映像（python）的 digest，以及從 node build stage 複製進來的 node 與 npm（版本由 Dockerfile 的 ARG 釘住、建置時檢查；node 另附 NVD 的 CPE，和 Syft 對 node 執行檔的標法相同，Grype、Dependency-Track 等以 CPE 比對的掃描器可以用它查 node 的 CVE；Trivy 不以 NVD 比對，查不到；npm 內建的相依套件不列）；同一個 commit 產出相同位元組。不含基底映像本身的作業系統套件。apt 套件 purl 的 `distro` 取自 Dockerfile 寫出的 apt 來源的 `Suites`（例如 `bookworm`）；`Suites` 混用兩個 Debian 發行版、沒有 `Suites`，或寫的不是發行代號，例如未展開的 `$VAR` 或 `stable` 這類別名，就拒絕產生。
- 發行流程產生 CycloneDX 1.6 SBOM：`scripts/package-release.py` 打包時把 `sbom.cdx.json` 放進 zip，也寫在 zip 旁邊；`--sbom PATH` 只產生 SBOM。內容是 `requirements.lock.txt` 的每個依賴（附 PyPI 每個發佈檔的 sha256）與 `frontend/dist` 實際用到的 npm 套件（附 sha512 與授權），只由鎖定檔產生，同一個 commit 產出的位元組相同；設定 `SOURCE_DATE_EPOCH` 時寫入時間戳。
- 刪除單一 run：`POST /runs/{id}/delete` 與控制台工具列的「刪除」，連同工作、事件、追溯、證據檔與已結束的租約紀錄一併移除；進行中或仍被複測指向的 run 會拒絕。
- 選用的保存期限 `VIBEAUDIT_RUN_RETENTION_DAYS`：設定天數後，控制台啟動時清除更舊的已完成 run。預設不自動清除任何 run。
- CI 加上 pip-audit、涵蓋率報告與前端 Prettier 格式檢查；ruff 加入 S、UP、SIM 規則。

### 變更
- challenger 的質疑隨所質疑的發現送給 threat_modeler：原本質疑只成為報告註記，沒有任何下游用到。threat_modeler 的指示寫明質疑是單一模型的反證、不是判定，不得因此刪除或降級發現，有疑問的發現應寫成案例能實測的威脅，由黑箱執行的結果定案。質疑本身仍不改變發現狀態、不影響任何閘門。
- `requirements.lock.txt` 拆成兩份：它只留產品執行期需要的套件（`pyproject.toml` `dependencies` 的閉包，87 個），pytest、mypy、ruff、hypothesis、coverage 等 15 個測試與 lint 工具移到新的 `requirements.dev.lock.txt`。`setup.sh`／`setup.ps1` 只裝前者，所以操作者的環境不再裝開發工具；跑測試的 CI job、`dev-env.sh` 與 SessionStart hook 兩份一起裝。`tests/test_supply_chain.py` 檢查兩份的分界與各 workflow 裝的是哪一份。
- CI 新增 advisories job：每次 push 與 pull request 都以 `scripts/dependency-drift.py --advisories` 對全部鎖定檔查 OSV，包含 `frontend/package-lock.json` 與工具映像的 `deploy/worker/locks`；原本這兩處只有每週的 dependency-drift 報告會查。`--advisories` 只查 OSV、不查最新版本；連線失敗或 5xx 時最多重試 3 次。pip-audit 也一併掃 `requirements.dev.lock.txt`。
- pull request 的突變測試閘門（`mutation-pr.yml`）預設開啟，repository variable `VIBEAUDIT_MUTATION=false` 才關閉；每週完整執行維持選用。
- 相依更新改由每週的 dependency-drift 報告與 `scripts/hash-lock.py` 處理，移除 Dependabot 版本更新設定（它的 pull request 無法重產 `source-manifest.sha256` 與雜湊鎖定檔）。
- 進度串流（`GET /api/runs/{id}/events`）不再每 0.5 秒為每個開著的串流查資料庫：store 在交易 commit 後、engine 在嘗試結束後喚醒它（`progress.ProgressFeed`），串流讀出游標後的事件，再送出結束通知。兩次讀取至少相隔 0.5 秒，閒置時以 15 秒心跳補讀。SSE 協定不變。

### 移除
- 未使用的相依 `langgraph-checkpoint-postgres` 與 `psycopg` 的 pool 附加套件。

### 修正
- 審查員的備援原本只比對操作者填的家族標籤：與另一位審查員同一個模型（provider、model_id、endpoint 相同）、只換了家族名稱的備援會通過驗證，那位審查員拒答時兩份審查出自同一個模型，家族多樣性閘門仍放行。一個備援也能同時代替多位審查員，這種設定一定過不了閘門，卻要等三份審查都付費後才失敗。現在建立 run 時就拒絕：審查員的備援不得與其他審查員、或其他審查員的備援使用相同的模型設定或家族，一個備援只能代替一位審查員。
- 設定驗證錯誤沒有中文：pydantic 在 validator 的訊息前加上 `Value error, `，查不到 `messages.py` 的對照，`domain.py` 的 25 條驗證訊息也有 16 條沒有中文，而且 `test_error_messages.py` 沒有掃描它們。控制台建立 run 時的錯誤由 FastAPI 預設處理，完全沒有 `detail_zh`。現在請求本文驗證失敗時，`detail` 維持原本的列表，另外附上逐條翻譯的 `detail_zh`；衍生 manifest（例如複測）的驗證錯誤去掉前綴後再翻譯；`domain.py` 的訊息全部補上中文，測試也涵蓋它們。
- 對有本文的回應，宣告的 Content-Length 超過回應上限時會在讀取前拒絕；但這個檢查原本排在判斷 HEAD 與 204 之前，所以大型下載端點的 HEAD 一律以 `declared_too_large` 被擋下，案例只能得到 inconclusive，與「HEAD 不論 Content-Length 都沒有本文」的設計不符。現在 HEAD 與 204 不看 Content-Length。
- sequence 裡宣告有副作用（`side_effects: true`）的 GET 在逾時或被重新導向時，原本被當成唯讀請求記為已知結果；sequence 的步驟本身不帶 `side_effects`，supervisor 只看了步驟。現在依請求計畫的 `read_only` 判斷，這種請求記為 `outcome_unknown`。
- 單次模型呼叫原本只受 profile 的逾時限制（最長 30 分鐘），`max_seconds` 是 60 秒的 run 也可能等一次呼叫 30 分鐘。現在每次呼叫最多等到 run 時間預算的剩餘時間（至少 1 秒）；時間用完時還在進行的呼叫以逾時結束，用量不明，與其他逾時一樣停止之後的付費呼叫。
- 進度串流的 `Last-Event-ID` 沒有上限：SQLite 綁不進超過 64 位元的整數，串流在開始送出後才失敗而中斷。現在超過事件序號可能的最大值（2³¹−1）時視為已讀完全部事件。
- 儲存專案或模型設定前沒有確認自己仍持有 controller 鎖；資料庫的鎖被別的程序拿走後，原程序仍會寫入設定。現在和其他寫入一樣拋出 `ControllerBusy`。
- worker 進入點在例外分支確實撤銷租約。
- PostgreSQL：交易進行中資料庫連線被切斷後，下一個交易誤把斷線的連線當成外層交易，沒有送 `BEGIN`，每條語句各自提交。收尾時 `finish_job` 的存檔一失敗，job 已記為 finished、run 卻沒有它的執行紀錄，續跑會再送一次該請求。現在以 store 自己的交易旗標判斷巢狀。
- 白箱掃描器的 worker 清理未確認時（例如掃描中取消、supervisor 沒能確認容器已移除），run 原本以可續跑的 `cancelled` 收尾，後續掃描器也照跑。現在比照黑箱：設定 `workers_pending_cleanup`、停止後續掃描器，run 停在 `cancelling` 等操作者 reconcile，不能續跑。
- run 的 `target_ca_pem` 原本沒有交給送出請求的 supervisor，以私有 CA 簽署憑證的 HTTPS 目標因此一律以 `tls_untrusted` 被擋下。現在黑箱的 supervisor 會收到它；白箱的 supervisor 不對目標送出請求，跟其他目標範圍欄位一樣拿不到。
- 控制台切換評估時，前一個評估晚到的回應（載入、動作、證據裁決）只更新側欄，不會把畫面拉回去；匯出報告的錯誤等畫面狀態也不再殘留到下一個評估。
- 模型回答在用量不明時重複計入：重試前已計量的那次呼叫，用量既計入 run，又留在保留額度裡；用量不明的呼叫回報的部分 tokens，也同時計入用量與保留額度。run 的「用量＋保留額度」因此偏高，同時進行的另一個回答計量後可能被誤判超出預算。現在已計量的只算一次，保留額度只留那次呼叫還沒計入的部分。
- 白箱階段審查結束後、存檔審查結果時若失敗或被取消，靜態掃描器的 task 原本不會被取消也沒人等待，run 收尾刪除 staged 副本時它仍在讀取。現在審查存檔完成前任何一步結束，都會先取消並等掃描器結束再往上拋。
- worker lease 的 TTL 預設 5 秒（`provision-runtime.py` 寫入 10 秒），撐不過 PostgreSQL lease 資料庫上一次最慢的續約（逾時的語句 2 秒＋重連 3 秒＋重送 2 秒）：資料庫卡住一次，健康的 worker 就會因 lease 過期被結束，與「容忍暫時性錯誤」的設計不符。現在 Docker 後端要求 TTL 超過最慢續約的兩倍，預設與 `provision-runtime.py` 都改為 20 秒；太小的設定會被拒絕。

### 安全性
- 模型設計的 oracle 不能再挑出必然通過的組合：test_designer 可以挑一個 positive control 讀得到、但與受保護資料無關的字串當 canary，再允許 200，目標以 200 洩漏資料時案例照樣判 pass，複測還會因此把發現改成 resolved_in_retest。現在模型設計的 deny_sensitive oracle 只能允許 401、403、404；操作者核准案例時可在控制台逐案勾選「已檢查這個 oracle」（`approve-cases` 的 `oracle_checked`），複測中有未確認的模型 oracle 時，全部通過也不改發現狀態，SARIF 不加 suppression，報告寫明未確認的案例。案例卡片也開始顯示 `forbidden_text`。
- commander 的 focus 不再三位 reviewer 共用：commander 讀過受測儲存庫的檔名後寫 focus，檔名若把它引到別處，三位 reviewer 會被一起引過去，三份審查的獨立性因此打折。現在操作者在 manifest 中排最後的 reviewer 不收 focus（由操作者的順序決定，commander 改變不了），封存的 review 以 `commander_focus` 記下是否收到，控制台的審查小組標出沒收到的那位。
- 白箱掃描的發現在匯入時依規則與檔案收斂：受測儲存庫若讓掃描器容器執行了它的程式，容器可以靠「回報哪些規則、檔案、行號」把 staging 副本裡的機密檔編碼帶出。現在 semgrep 發現的檔案須是該規則宣告語言的副檔名；OSV 發現的檔案須是 PyPI／npm 鎖定檔，且該公告影響的套件名稱須出現在那個檔案裡；harness 規則清單以外的規則不再匯入（原本以 unrecognized-rule 帶著檔案與行號匯入）；每個檔案至多匯入 10 筆（OSV 50 筆），超過的記為缺口。gitleaks 的規則可以命中任何檔案，只受每檔筆數約束。
- 只有 gitleaks 讀得到 staging 副本裡的機密檔：staging 另產一份不含機密檔的副本給 semgrep 與 OSV 掛載（機密檔的判斷與模型 snapshot 相同：`.env*`、金鑰與憑證副檔名、`credentials`、`secrets.*` 及 `.ssh`、`.aws` 等目錄）。原本三個掃描器都掛含機密檔的副本，任何一個被受測儲存庫攻破，都能把機密編碼在回報的發現裡帶出；現在只剩 gitleaks，它的通道大小不變。續跑時沿用舊格式（只有一份副本）的 staging 紀錄會先丟棄再重新 stage。
- 白箱掃描的 gitleaks 加上 `--ignore-gitleaks-allow`：受測儲存庫原本可以在密鑰那一行加上 `gitleaks:allow` 註解，讓 gitleaks 跳過它（`.gitleaksignore` 早已封住）。
- 依名稱略過的建置輸出目錄（`build`、`dist`、`.next`）裡若有 snapshot 會讀的檔案，改記為缺口而不是限制：受測儲存庫原本可以把程式放進 `src/build/` 之類的目錄，掃描器與模型都看不到，run 仍會是 completed。只有資源檔的建置輸出，以及 `.git`、`node_modules`、`venv` 與快取目錄，維持記為限制。搜尋有上限（2000 個項目），走不完或讀不了也記為缺口。
- 工具映像的 `apt-get` 改讀固定的 Debian snapshot：`Dockerfile.tools.locked` 原本從 deb.debian.org 裝當下最新的 `libodbc2`，每次重建可能裝到不同版本。現在讀基底映像建置當天（2026-09-19）的 snapshot.debian.org，並把 `libodbc2` 與 `libltdl7` 釘在確切版本；簽章仍由 Debian archive keyring 驗證。
- 清理未確認而留在主機上的 worker 工作目錄裡，supervisor 寫的 `supervisor-result.json` 可能含有目標回顯的模型金鑰：supervisor 會遮蔽目標憑證與擷取的 session，但從不持有模型金鑰。現在 supervisor 結束後，控制器依 run 的全部憑證重新遮蔽這份紀錄。控制器在 supervisor 寫完之前就失聯時，這份紀錄仍可能含有模型金鑰。
- 升級有安全公告的 npm 依賴：控制台建置用的 `semver` 6.3.1 → 6.3.2（GHSA-rfgr-cjwv-66j6）；工具映像的 `minimatch` 11.0.9 → 11.0.13（GHSA-3924-r96c-gp9w）、`cross-spawn` 7.0.6 → 7.1.1（GHSA-ghv9-86vm-4v8m、GHSA-m6qr-m48x-3xhh、GHSA-w3gc-668g-rf8f）與 `ws` 8.21.3 → 8.23.0（GHSA-37g9-w4hg-h9qr）。`@opencode-ai/sdk` 把 cross-spawn 鎖在 7.0.6、`engine.io-client` 要求 ws `~8.21.0`，所以這兩個在 `deploy/worker/locks/package.json` 以 `overrides` 指定修正版。工具映像要依 `Dockerfile.tools.locked` 重建，並重新記錄映像 ID。
- 原始碼快照的遮蔽補上三種形式：三引號的多行祕密值、`credentials` 欄位的 `user:password`，以及 `curl -u`／`--user` 的密碼。
- 原始碼快照的遮蔽再補三種漏洞，原本這些值會原文送給模型：YAML 多行區塊值（`password: |`、`>-`，只遮掉了 `|` 記號）、值內含跳脫引號的祕密（`"ab\"cd"` 遮到 `\"` 就停），以及 Kubernetes `kind: Secret` 的 `data:`／`stringData:`（鍵名不含祕密字樣，例如 `tls.key`、`.dockerconfigjson`，整段沒遮）。Secret 只遮值，鍵名與 metadata 保留；ConfigMap 不受影響。
- 修補併發與安全缺陷並做安全硬化（run 版本檢查、單一控制者鎖等）。
- Markdown 報告濾掉控制字元、bidi 與零寬字元，和 SARIF 一致。原本只換掉換行，模型寫的發現標題若夾帶 RLO 之類的 bidi 控制字元，報告檢視器會把文字倒序顯示（Trojan Source 式偽裝）。
- 目標位址的黑名單補上 Azure WireServer `168.63.129.16` 與 Oracle 舊版 metadata `192.0.0.192`，並解碼 IPv4 相容格式（`::a.b.c.d`）與 Teredo 的 client 位址；RFC 8215 本地使用的 NAT64 `64:ff9b:1::/48` 依 `/48`、`/56`、`/64` 各解一次，任一種解出拒絕的位址就拒絕。原本這些寫法都能把請求送到 metadata 服務。
- 目標位址的黑名單補上 GCP 的 IPv6 metadata `fd20:ce::254`，操作者案例也不能再帶 `Metadata-Flavor` header。這個位址落在 ULA（`fd00::/8`）內，原本會被當成一般的私有 staging 位址放行；在 GCP 上，不帶測試身分的案例可以把 service account token 抓回證據。
- 原始碼快照的遮蔽再補三種常見寫法，原本這些值會原文送給模型：JS/TS 反引號字串（`` password = `…` ``）、以字串傳入機密名稱後緊接的參數值（`os.environ.setdefault("DB_PASSWORD", "…")`、`headers.set("X-Api-Key", "…")`），以及機密名稱後的字面備援值（`process.env.DB_PASSWORD || "…"`、`??`、`or`）。PHP 的 `define('…', '…')` 改由同一條規則處理，值內含跳脫引號時也整段遮掉。
- 白箱掃描器的 staging 副本目錄改為不論 umask 都是 0755。原本 `mkdir` 的 mode 會被 umask 遮掉，控制器以 `UMask=0077` 之類的設定執行時，容器內的掃描器使用者進不了任何目錄，掃描可能看起來是乾淨的。存放副本的上層目錄仍是 0700。

## [0.2.1] - 2026-11-29

### 新增
- 以證據把關的多模型資安測試工作台首個公開版本：指揮官協調多個獨立審查模型，從白箱審查、威脅建模到威脅導向驗證，每個結論都連回證據。
- React 控制台（中英雙語）、以能力租約（lease）隔離的受限工作容器，以及離線合成示範流程。

### 安全性
- 工作容器以獨立監督程式管理生命週期；目標憑證只進監督程式，不進工作任務檔；證據檔與工作目錄採owner-only 權限。

---

# Changelog

This file follows Keep a Changelog, and version numbers follow Semantic Versioning.

## [Unreleased]

### Added
- Releases are built in CI with build provenance: on a `v*` tag, `.github/workflows/release.yml` checks that the tag names the version, that the console builds to the committed `dist/` and that `source-manifest.sha256` matches the tree, then packages the zip, both SBOMs and `SHA256SUMS`, attests them with `actions/attest-build-provenance` (SLSA build provenance signed through Sigstore) and drafts the release. A download can be checked with `sha256sum -c` and `gh attestation verify` (see SECURITY.md).
- A CycloneDX 1.6 SBOM of the tool image: `scripts/package-release.py --tools-sbom PATH`, also packaged into the zip (`tools-sbom.cdx.json`) and beside it. It is read from `Dockerfile.tools.locked` and `deploy/worker/locks`: every pin of both Python locks (with sha256), every package of the npm lock that installs on Linux (with sha512; one limited to another operating system is left out, the CPU and libc variants all stay), the pinned apt packages and the base image (python) by digest, and the node and npm copied from the node build stage (at the versions the Dockerfile's ARGs pin and the build checks; node also carries its NVD CPE, as Syft marks a node binary, with which a scanner that matches by CPE, such as Grype or Dependency-Track, can look up its CVEs; Trivy, which does not match against NVD, cannot; npm's bundled dependencies are not listed); one commit gives the same bytes. The base image's own operating system packages are not in it. The apt packages' purls take their `distro` from the `Suites` of the apt sources the Dockerfile writes (such as `bookworm`); `Suites` that name two Debian releases, that are missing, or that hold a suite that is no release codename, such as an unexpanded `$VAR` or an alias like `stable`, are refused.
- The release gets a CycloneDX 1.6 SBOM: `scripts/package-release.py` puts `sbom.cdx.json` into the zip and writes it beside the zip, and `--sbom PATH` writes the SBOM only. It lists every pin of `requirements.lock.txt` (with the sha256 of each file PyPI publishes for it) and the npm packages `frontend/dist` is built from (with their sha512 and license). It is read from the lock files alone, so one commit gives the same bytes; `SOURCE_DATE_EPOCH`, when set, becomes its timestamp.
- Deleting one run: `POST /runs/{id}/delete` and Delete on the console toolbar remove it with its jobs, events, trace, evidence files and ended lease records; a run in flight, or one that retests still point to, is refused.
- An optional retention window, `VIBEAUDIT_RUN_RETENTION_DAYS`: with a number of days set, the console prunes older completed runs at startup. By default no run is pruned automatically.
- CI gained pip-audit, a coverage report and a Prettier format check for the console; ruff gained the S, UP and SIM rules.

### Changed
- A challenger's challenges go with the finding they question to the threat_modeler: they used to end up only as report notes that nothing downstream read. The threat_modeler is told that a challenge is counter-evidence from one model, not a verdict, that it must not drop or downgrade a finding for it, and that a questioned finding is to be written as a threat a case can test, so the black-box execution settles it. A challenge still changes no finding's state and no gate.
- `requirements.lock.txt` is split in two: it keeps only what the product runs (the closure of `pyproject.toml`'s `dependencies`, 87 pins), and the 15 test and lint tools (pytest, mypy, ruff, hypothesis, coverage and the like) move to the new `requirements.dev.lock.txt`. `setup.sh`/`setup.ps1` install the first only, so an operator's environment no longer gets the development tools; the CI jobs that run tests, `dev-env.sh` and the SessionStart hook install both. `tests/test_supply_chain.py` keeps the two apart and checks which one each workflow installs.
- A new advisories job in CI checks every lock file against OSV on every push and pull request with `scripts/dependency-drift.py --advisories`, `frontend/package-lock.json` and the tool image's `deploy/worker/locks` included; those two were checked only by the weekly dependency-drift report. `--advisories` asks OSV only, without the latest releases, and asks again up to 3 times after a dropped connection or a 5xx. pip-audit now scans `requirements.dev.lock.txt` too.
- The pull-request mutation gate (`mutation-pr.yml`) is on by default and turns off only with the repository variable `VIBEAUDIT_MUTATION=false`; the weekly full run stays opt-in.
- Dependency updates go through the weekly dependency-drift report and `scripts/hash-lock.py`; the Dependabot version-update configuration is removed (its pull requests cannot regenerate `source-manifest.sha256` or the hash-checked lock files).
- The progress stream (`GET /api/runs/{id}/events`) no longer queries the database every 0.5 seconds for each open stream: the store wakes it once a transaction commits and the engine once an attempt ends (`progress.ProgressFeed`), and the stream delivers events after the cursor before signalling completion. Reads are at least 0.5 seconds apart, with a 15-second idle heartbeat for catch-up. The SSE protocol is unchanged.

### Removed
- The unused dependencies `langgraph-checkpoint-postgres` and the `psycopg` pool extra.

### Fixed
- A reviewer's fallback was compared only by the family label the operator writes: a fallback running another reviewer's model (same provider, model_id and endpoint) under a new family name passed validation, so when that reviewer refused, two reviews came from one model and the family diversity gate still let them through. One fallback could also stand in for several reviewers, a setup that can never pass the gate yet failed only after all three reviews had been paid for. Both are now refused when the run is created: a reviewer's fallback may not share a model configuration or family with another reviewer or another reviewer's fallback, and a fallback stands in for at most one reviewer.
- Run configuration errors had no Chinese wording: pydantic puts `Value error, ` before a validator's message, so it matched no entry in `messages.py`; 16 of the 25 validation messages in `domain.py` had no Chinese wording either, and `test_error_messages.py` did not scan them. Errors from creating a run in the console went through FastAPI's default handler, with no `detail_zh` at all. A request body that fails validation now keeps its `detail` list and adds a `detail_zh` translating each entry; a derived manifest's (such as a retest's) validation error is translated after the prefix is removed; every `domain.py` message has Chinese wording, and the test covers them.
- A response with a body is refused before it is read when its declared Content-Length passes the response limit, but that check came before the HEAD and 204 test, so a large download's HEAD was always refused as `declared_too_large` and its case could only be inconclusive, against "a HEAD answer has no body whatever its Content-Length". HEAD and 204 answers now ignore Content-Length.
- A GET a case declares `side_effects: true` for was taken as a read in a request sequence, so a timeout or a redirect was recorded as a known outcome: a sequence step carries no `side_effects` of its own and the supervisor asked the step. The request plan's `read_only` now decides, and such a request stays `outcome_unknown`.
- One model call was bounded only by the profile's timeout (up to 30 minutes), so a run with `max_seconds` of 60 could wait half an hour for one call. A call now waits at most what the run's time budget has left (at least 1 second); a call still running when the time is spent ends as a timeout with unknown usage and, as any timeout does, stops further paid calls.
- The progress stream's `Last-Event-ID` had no upper bound: SQLite cannot bind an integer past 64 bits, and the stream failed after it had started. A cursor past the largest event number there can be (2³¹−1) now reads as having seen every event.
- Saving a project or model setting did not confirm that the process still held the controller lock, so a process whose database lock another one had taken kept writing settings. It now raises `ControllerBusy` as every other write does.
- The worker entry point revokes its lease on the exception path.
- PostgreSQL: after a dropped connection ended a transaction, the next transaction took the dead connection for an outer one, sent no `BEGIN` and committed each statement on its own. When the save in a closeout's `finish_job` then failed, the job stayed finished while the run had no execution for it, and resume would send that request again. Nesting is now decided by the store's own transaction flag.
- When a white-box scanner's worker cleanup was unconfirmed (a cancel mid-scan, say, or a supervisor that could not confirm the container was removed), the run closed as a resumable `cancelled` and the remaining scanners still ran. Now, as in black-box, `workers_pending_cleanup` is set, the remaining scanners are stopped and the run stays `cancelling` until the operator reconciles it; it cannot be resumed.
- A run's `target_ca_pem` never reached the supervisor that sends its requests, so an HTTPS target whose certificate a private CA signed was always refused as `tls_untrusted`. The black-box supervisor now receives it; the white-box supervisor, which sends nothing to a target, gets it no more than the other target-scope fields.
- When the console switches runs, a late reply about the previous run (a load, an action or an evidence decision) only updates the sidebar instead of pulling the view back, and view state such as a report export error no longer carries over to the next run.
- A model answer double-counted on unknown usage: a call metered before the retry was both added to the run's usage and kept in the reservation, and any tokens a call of unknown usage reported were too. The run's usage plus reservations ran high, and another answer in flight could be taken for over budget once metered. What was metered now counts once, and the reservation keeps only the part of that call not yet counted.
- When saving the white-box reviews failed or was cancelled, the static scanner's task was neither cancelled nor awaited, and went on reading the staged copy that the run's cleanup was deleting. Now any exit before the reviews are saved cancels the scanner and waits for it to end first.
- The worker lease TTL defaulted to 5 s (`provision-runtime.py` wrote 10 s), shorter than one renewal at the PostgreSQL lease database's worst case (a timed-out 2 s statement, a 3 s reconnect and the 2 s retry): one stall of the database ended a healthy worker on an expired lease, against the design that tolerates transient errors. The Docker backend now requires a TTL above twice the worst renewal; the default and `provision-runtime.py` use 20 s, and a smaller setting is refused.

### Security
- A model-designed oracle can no longer be one that always passes: the test_designer could take as its canary a string a positive control reads but that has nothing to do with the protected data, allow 200, and have the case pass while the target leaked that data with a 200; a retest would then turn the finding resolved_in_retest. A model-designed deny_sensitive oracle now allows only 401, 403 and 404; while approving the cases the operator can tick "I checked this oracle" case by case in the console (`oracle_checked` of `approve-cases`), and a retest with an unconfirmed model oracle among its cases changes no finding even when everything passes, adds no SARIF suppression, and the report names the unconfirmed cases. Case cards now show `forbidden_text` too.
- The commander's focus is no longer shared by all three reviewers: the commander writes it after reading the repository's file names, and names that steered it would steer every reviewer with it, eroding the independence of the three reviews. The reviewer the operator lists last in the manifest now reads none of it (the operator's order decides, the commander cannot change it); each sealed review records whether it read the focus as `commander_focus`, and the console's review panel marks the one that did not.
- White-box scanner findings are bounded by rule and file on import: had the repository under test got the scanner container to run its code, the container could spell out the staging copy's secret files through which rules, files and lines it reported. A semgrep finding's file must now have a suffix of a language its rule declares; an OSV finding's file must be a PyPI or npm lockfile naming a package the advisory affects; a rule outside the harness's list is no longer imported (it was, as unrecognized-rule with its file and line); and a file imports at most 10 findings (50 for OSV), the rest a gap. A gitleaks rule can match any file, so it is bound by the per-file limit alone.
- Only gitleaks can read the secret files of the staging copy: staging makes a second copy without them for semgrep and OSV to mount (secret files are told apart as the model snapshot tells them: `.env*`, key and certificate suffixes, `credentials`, `secrets.*`, and directories such as `.ssh` and `.aws`). All three scanners mounted the copy holding the secrets, so any one of them the repository under test subverted could spell them out in the findings it reported; now only gitleaks can, through a channel no smaller than before. A resumed run whose staging record has the old single copy is discarded and staged again.
- The white-box gitleaks scan runs with `--ignore-gitleaks-allow`: the repository under test could put a `gitleaks:allow` comment on a secret's line to have gitleaks skip it (`.gitleaksignore` was already shut out).
- A build-output directory skipped by name (`build`, `dist`, `.next`) that holds a file the snapshot would read is now a gap rather than a limitation: the repository under test could put code in `src/build/` or the like, and neither scanners nor models saw it while the run still completed. Build output holding assets only, and `.git`, `node_modules`, `venv` and the caches, stay limitations. The search is bounded (2000 entries); one it cannot finish or read is a gap too.
- The tool image's `apt-get` reads a fixed Debian snapshot: `Dockerfile.tools.locked` installed whatever `libodbc2` deb.debian.org had at build time, so a rebuild could get another version. It now reads snapshot.debian.org as of the base image's build day (2026-09-19) and pins `libodbc2` and `libltdl7` at exact versions; the Debian archive keyring still verifies the signatures.
- A worker work tree left on the host while its cleanup is unconfirmed holds the supervisor's `supervisor-result.json`, which could carry a model key a target echoed: the supervisor redacts target credentials and captured sessions but never holds the model keys. Once the supervisor has exited, the controller now redacts that record with every credential of the run. If the controller is lost before the supervisor finishes writing, the record can still hold a model key.
- npm dependencies with advisories are upgraded: the console build's `semver` 6.3.1 → 6.3.2 (GHSA-rfgr-cjwv-66j6); in the tool image `minimatch` 11.0.9 → 11.0.13 (GHSA-3924-r96c-gp9w), `cross-spawn` 7.0.6 → 7.1.1 (GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f) and `ws` 8.21.3 → 8.23.0 (GHSA-37g9-w4hg-h9qr). `@opencode-ai/sdk` pins cross-spawn at 7.0.6 and `engine.io-client` asks for ws `~8.21.0`, so `deploy/worker/locks/package.json` names the fixed releases of those two in `overrides`. The tool image has to be rebuilt from `Dockerfile.tools.locked` and its image ID recorded again.
- Source snapshot redaction covers three more forms: multi-line triple-quoted secret values, `user:password` under a `credentials` field, and the password of `curl -u` / `--user`.
- Source snapshot redaction closes three more gaps through which values reached the model verbatim: YAML block scalars (`password: |`, `>-`, where only the `|` was replaced), secret values holding an escaped quote (`"ab\"cd"` was cut at the `\"`), and a Kubernetes `kind: Secret`'s `data:` / `stringData:` (keys with no secret word, such as `tls.key` or `.dockerconfigjson`, were not touched at all). A Secret loses only its values; its keys and metadata stay, and a ConfigMap is not affected.
- Concurrency and security defects fixed, with hardening (run version checks, the single-controller lock and others).
- The Markdown report drops control, bidi and zero-width characters, as SARIF does. It replaced only line breaks, so a model's finding title carrying a bidi control such as RLO could show the reader reversed text (Trojan Source style).
- The target address blocklist adds Azure's WireServer `168.63.129.16` and Oracle's legacy metadata `192.0.0.192`, and decodes the IPv4-compatible form (`::a.b.c.d`) and a Teredo client address; RFC 8215's local-use NAT64 `64:ff9b:1::/48` is read at `/48`, `/56` and `/64`, and refused when any reading reaches a refused address. Each of these spellings could send a request to a metadata service.
- The target address blocklist adds GCP's IPv6 metadata address `fd20:ce::254`, and an operator case can no longer carry a `Metadata-Flavor` header. The address sits inside the ULA range (`fd00::/8`), so it passed as an ordinary private staging address; on GCP a case without a test identity could fetch the service account token into the evidence.
- Source snapshot redaction closes three more common forms through which values reached the model verbatim: JS/TS template literals (`` password = `…` ``), the value passed right after a secret-like name given as a string (`os.environ.setdefault("DB_PASSWORD", "…")`, `headers.set("X-Api-Key", "…")`), and a literal fallback after a secret-like name (`process.env.DB_PASSWORD || "…"`, `??`, `or`). PHP's `define('…', '…')` is now handled by the same rule, which also redacts a value holding an escaped quote in full.
- The directories of the whitebox scanners' staged copy are 0755 whatever the umask. `mkdir`'s mode passed through the umask, so with a controller run under `UMask=0077` or similar the scanner user inside the container could enter no directory and the scan could look clean. The parent that holds the copies stays 0700.

## [0.2.1] - 2026-11-29

### Added
- First public release of the evidence-gated multi-model security testing workbench: a commander coordinates several independent reviewer models, from white-box review through threat modeling to threat-driven verification, with every conclusion linked back to evidence.
- A bilingual React console, bounded worker containers isolated by capability leases, and an offline synthetic demo flow.

### Security
- Worker containers are driven through an independent supervisor; target credentials reach only the supervisor, never the worker task file; evidence files and work directories use owner-only permissions.
