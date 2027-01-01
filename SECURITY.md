# 安全政策

## 支援的版本

**安全提醒**　僅使用 [v0.2.3 發行頁](https://github.com/chinchiang/MultiAgentBeta/releases/tag/v0.2.3) 公開的 `vibe-audit-0.2.3.zip`。若尚未公開，請等待獨立核准與正式發布。驗證建置來源證明和雜湊後再解壓。舊版缺少後續安全修正。

只有 0.2.3 會收到安全修補。更早的版本不在支援範圍內，請先升級到 0.2.3 再回報問題。

| 版本 | 是否支援 |
| --- | --- |
| 0.2.3 | 是 |
| 低於 0.2.3 | 否 |

## Phase 2.7.0 持續稽核與復原

每日臺灣時間 11:43 排定 image-audit，12:17 排定 dependency-drift。合併至預設分支後生效。維護者應檢查兩份執行結果，若缺跑則手動執行。發現公告時保留原始收據，先確認產品與建置環境各自的套件、版本及架構，透過獨立審查修補。不得以更新基準掩蓋新命中。

- glibc：只要 Debian trixie 或 trixie-security 套件版本、修補版或狀態改變，稽核就要求審查。等 [Debian](https://security-tracker.debian.org/tracker/CVE-2026-146838) 確認穩定版已修補，固定簽署快照和雙架構摘要。先重建 16 個映像，重驗載入器、套件清單、掃描、跨主機重建和整合測試，再於同一 PR 移除 sid 來源及專用判定。不可僅憑版本號自動切換。
- SQLite：五筆 FTS5 公告需同時比對編譯選項、模組及實際建表結果。CVE-2025-70873 涉及 ZIP 擴充，檢查模組及函式。CVE-2021-45346 涉及損毀的資料庫，禁止匯入不受信任的資料庫檔案。記憶體內測試不能排除此風險。七筆均持續追蹤。
- Semgrep：在驗證 wheel 發布者及鎖定雜湊後，從最終映像讀取 Core 全目錄比對，僅排除 wheel 內已由系統替代的 libm、libresolv 與 libgcc_s。證據連結至映像、wheel 與各檔案摘要。此驗證無法證明每個內嵌函式庫均有獨立簽章，仍需辨識其上游版本與公告。

### 復原程序與限制

1. 停止接收工作，停止所有寫入者並確認租約已釋放。記錄提交、映像摘要、資料目錄與 PostgreSQL 版本。以受限制的角色執行 `pg_dump -Fc`，另將同一時間點的資料目錄、設定與證據檔備份。分開保護金鑰。加密異地保存資料，雜湊清單須由獨立可信來源保管。
2. 核對備份雜湊。在全新資料庫以 `pg_restore --single-transaction` 還原，檔案還原至新目錄，不覆寫原環境。切換前驗證設定、工作紀錄、證據歸屬、摘要及合成流程。若失敗，隔離失敗環境，使用升級前的備份與對應程式，先核對切換後新增的資料再決定如何重播。不可讓舊版直接寫入已升級資料庫。
3. 在完整 Git 歷史、已安裝鎖定相依且已拉取固定 PostgreSQL 映像的 Linux 環境執行 `bash scripts/recovery-drill.sh`。演練只使用拋棄式資料庫與合成資料，將 0.2.1 的備份分別還原給目前及舊版儲存程式。需安裝 GnuPG。本機只模擬傳輸。請勿將舊版重新公開部署。

整合測試以每次隨機產生的密碼用 GnuPG AES-256 加密備份，僅上傳密文至 GitHub Actions，保留一天。原始叢集與本機密文移除後，從遠端下載，依同一台執行器保留的 SHA-256 驗證，再解密至全新叢集。artifact 服務偶爾在上傳剛完成的同一秒查不到它（回報 Artifact not found），所以第一次下載失敗時等 30 秒再下載一次，第二次也失敗才算演練失敗；等待與重試都計入下面的 RTO（平常約 6 秒）。密碼只存於執行器私人目錄，演練後刪除。工作摘要記錄 `vibe-audit/recovery-drill/v1`。復原點目標（RPO）從停止寫入的快照時間算至模擬故障，上限 60 秒。復原時間目標（RTO）從模擬故障算至下載、解密、資料與租約核對、升級及回復驗證結束，上限 180 秒。超限即失敗。此演練未涵蓋持續寫入、整台執行器遺失、異區金鑰保管、正式資料量或完整舊版相依。正式環境需另行驗收。

### 跨主機時間點復原與租約壓力測試

`integration.yml` 的兩台 Linux 執行器在同一次嘗試中平行執行。接收端產生一次性 RSA 金鑰對，只分享公開憑證。來源端在合成資料持續寫入時使用 `pg_basebackup`，另封存預寫日誌（WAL）。演練先記錄一筆只能從 WAL 找回的派送，再建立 `drill_cut` 復原點，接著多寫一筆並刪除合成評估。模擬控制端與工作端程序中斷並銷毀原叢集。來源端以 OpenSSL CMS（AES-256-GCM、RSA-OAEP）加密暫存的備份、日誌與證據，傳送密文後刪除本機副本，才提供 SHA-256 摘要。公開憑證、密文和摘要保留一天。私鑰留在接收端，結束時清除。重跑時須同時重跑兩個角色。

接收端核對摘要、解密、檢查執行嘗試與 Linux 開機識別碼，再用 `pg_verifybackup` 驗證實體備份。還原至指定點後核對交易範圍、所有應用資料表與證據，撤銷未結租約，拒絕舊工作端續租、回寫與重播。RPO 從快照標記算至模擬程序中斷，RTO 從中斷算至可寫入及驗證完成，包含加密與傳輸。artifact 服務偶爾已經列出對方主機剛上傳的檔案，同一秒的下載卻回報 Artifact not found，所以每次下載對方的檔案時，第一次失敗就等 30 秒再下載一次，第二次也失敗才算演練失敗；接收端的兩次等待計入 RTO。沿用 60 秒及 180 秒門檻，跨機計時依賴兩台執行器的時鐘同步。演練在來源端仍可取用暫存備份時完成傳送。未驗證傳送前整機毀損、正式金鑰保管與輪替、跨區容災或正式負載。兩台虛擬機共用 GitHub Actions 信任範圍。

本機需使用固定的 PostgreSQL 映像、Linux、OpenSSL 3 與鎖定相依。執行 `PYTHONPATH=backend python scripts/pitr-drill.py local` 模擬雙端。執行 `PYTHONPATH=backend python scripts/lease-soak.py --seconds 1200 --restart-seconds 120`，以六個獨立連線每半秒競爭一個工作，在派送後重啟拋棄式資料庫。P95、P99 涵蓋取得租約、認領和登記派送，未包含重啟、外部請求或模型呼叫。

### 復原演練驗收與發行收據

演練涵蓋 PostgreSQL 重啟、截斷備份、缺少或損毀的證據、替換證據及已送出但未確認的工作。升級前先比對 public 結構描述中所有資料表的筆數與內容摘要，還原後撤銷模擬中的未結租約。完成的工作與未確認的工作都不得再次派送。僅在隔離的合成資料庫執行。正式復原仍須先停止原控制端並隔離舊工作程序，另行驗證所有正式資料與備份保存政策。

八種映像的正式收據採用 `vibe-audit/runtime-evidence/v1`，連結提交、來源清單、掃描器、元件清單、漏洞報告與 glibc 證據。另依映像綁定工具來源、宣告與實測清單、SQLite、ZAP 建置、Semgrep Core 及 OSV 收據。發行時重新計算檔案摘要，Semgrep 須符合固定版本且沒有未解公告。每次收集映像證據前重新查核 SQLite 七項公告與 glibc 穩定版狀態。將同次產生的 `native-advisories.json` 放在稽核目錄根目錄，才能離線重算收據。舊版已簽署的發行物維持原格式。

## 回報漏洞

請不要用公開的 issue 回報安全問題。請改用 GitHub 的安全通報（security advisory）私下回報：到本專案的 Security 分頁，選「Report a vulnerability」。請附上重現步驟、影響範圍，以及你所用的版本與執行環境。我們收到後會儘速回覆，並在修補發布後給予致謝。在修補釋出前，請勿公開揭露細節。

## 相依套件與映像更新

每日檢閱 dependency-drift 和 image-audit 結果。每月核對上游版本、維護狀態、基底映像摘要和 Debian 快照。重大公告立即開案。更新時在同一份 PR 調整版本、鎖定檔及建置配方，核對新相依，重新建置支援的架構，通過套件、整合及回歸測試後再發行。建置後端版本與工具建置鎖定檔一致。可編輯安裝前先依雜湊安裝執行期與建置鎖定檔，再用 `python -m pip install --no-build-isolation --no-deps -e .`。

`python scripts/dependency-drift.py --advisories` 查八份 Python／npm 鎖定檔及 base2048 建置用的 Cargo.lock、maturin.txt。結束碼 1 表示有未接受的公告，2 表示檢查不完整或例外無效。例外只適用於該檢查，須經 PR 審查。在 ACCEPTED 以（公告 ID、生態系、套件、固定版本）為鍵，指定 owner、reason、expires（UTC 日期，當日起失效）。報表列出每個公告在 OSV 中比固定版本新的修正版本；OSV 列有比固定版本新的修正版時，紀錄必須另寫 `fix_blocked_by`，說明為什麼不能升級，否則結束碼為 2。紀錄對不到任何現有的公告時，`--advisories` 與完整報表的結束碼也是 2。到期或已有修補時重新審查並移除。離線 OSV 資料庫下載時間需含時區且在最近七天內，過期時執行 `python scripts/provision-offline-db.py DIRECTORY`，重新核對清單。下載時間不能保證上游內容的新舊。

image-audit.yml 在原生 amd64、arm64 執行。執行相同建置後可在 Linux 專案根目錄重跑以下指令，指定全新的輸出目錄。稽核以映像 ID 核對實際清單和漏洞報告，保存資料庫時間。比對範圍為工具映像的 PyPI、npm 和 Debian 套件名稱與版本。額外套件含基底與內附相依，須人工審查。Node 執行檔版本由 Dockerfile 核對。Trivy 資料庫超過 48 小時、證據不完整、缺少宣告套件或有 HIGH／CRITICAL 命中均阻擋發行。命中數可能含同一公告的多個套件，需另評估可達性。

```sh
python scripts/image-audit.py --refresh --cache ../trivy-cache ../image-bills worker=vibeaudit-worker:audit gitleaks=vibeaudit-gitleaks:audit osv=vibeaudit-osv:audit tools=vibeaudit-tools:audit tools-node=vibeaudit-tools-node:audit
```

管理員可用 `python scripts/release-environment.py OWNER/REPO --create --reviewers ID1 ID2` 建立 release 環境，僅接受 v* 標籤。以兩個不同的 GitHub 使用者數字 ID 指定審查者。僅傳 OWNER/REPO 可唯讀檢查。發起者以外的一人須核准，管理員不得略過。main 的 PR 也需一人核准，新提交使過期核准失效。v* 標籤禁止修改與刪除。版本標籤觸發唯讀 CI、映像稽核及唯讀打包。發行工作不取出原始碼，核對清單摘要、檔名與所有檔案後才簽署並建立草稿。請先審查稽核產物及同一提交的整合測試，再人工發布。

PR 的 `dependency-regressions` 用同一次 OSV 查詢檢查相對於基底新增的相依項目，版本、鎖定檔或直接相依身分改變也算新增；升級後仍有公告，同樣會失敗。只有 `scripts/dependency-drift.py` 的 `ACCEPTED` 對完全相同的公告、生態系、套件與版本登記、且尚未到期的例外會略過，同一版本的其他公告仍會失敗，過期的例外會讓檢查停止。完整公告檢查仍涵蓋既有項目。映像稽核要求共用基底套件、各語言掃描結果、掃描器執行檔與 Go 模組證據。更新基底或掃描器時一併檢閱 `scripts/image-audit.py` 的必要套件。

發行的 `-tools-{arch}.cdx.json` 是相依總表。請以 `-tools-python-{arch}.cdx.json` 或 `-tools-node-{arch}.cdx.json` 對照實際映像，各有 amd64 和 arm64 版本。CI 分別核對兩份清單，並檢查工具隔離。

基底映像的多架構索引與平台摘要以 `deploy/base-images.lock.json` 為準。更新前執行 `python scripts/check-base-images.py --upstream` 與 `python scripts/check-debian-security.py`。每週相依檢查也執行這兩項。若有候選更新，在 PR 同步更新索引、平台摘要、Dockerfile、工作流程、部署文件、快照及對應版本，重新建置兩個架構。上游狀態改變後，仍須核對實際映像才能移除公告。

每個 PR 都執行 `image-regressions`。PR 以基底提交的 `deploy/debian-packages.lock.json` 分架構核對允許的命中組合，變更只能縮減該集合。首次導入時使用歷史清單 `docs/phase-2-5-advisories.csv`。只有原有的 HIGH 公告、映像、套件及版本組合可以通過。新增組合、CRITICAL、缺件或任一架構未完成都會失敗。修補後應經審查移除基準中已解除的組合，避免往後重新引入。排程、手動與發行仍以完整清單判定，所有 HIGH 與 CRITICAL 都阻擋發行。請核對 `advisory-diff.json` 的 `regressions`、`pr_blocked` 與 `release_blocked`。

## 第三方映像與工具清單

Phase 2.6.8 將上游映像與執行映像分開稽核，兩者都須通過。上游報告在 upstream/，執行映像報告在各工具目錄。部署前依 docs/LINUX_SETUP.md 重建兩個映像，再重產設定。ZAP 只保留無圖形介面的 Java 21、Python 監督入口和指定附加元件，包含啟動必要的 callhome，執行時維持斷網。禁止用此映像啟動瀏覽器或桌面工作。Semgrep 核對雙架構建置來源聲明與固定提交，arm64 另以 SHA-256 與原生 Alpine 金鑰驗證四個套件。建置聲明與本機標籤都不能證明發行者身分。

從專案根目錄執行 `python scripts/external-audit.py semgrep amd64 ../semgrep-bills --cache ../trivy-cache`。ZAP 使用 `zap` 和另一個輸出目錄。arm64 主機指定 `arm64`。每次使用全新輸出目錄。線上取得索引、平台清單、映像及掃描資料庫後，Trivy 在斷網容器讀取封存檔，不執行受檢映像。核對 `deploy/external-images.lock.json`、來源倉庫、索引、平台與組態摘要。這些檢查不能證明發行者身分。未驗證的簽章保留為 unverified。更新前須另查上游可用的簽署證據。

外部映像沒有已核准的 HIGH 或 CRITICAL 基準。正式映像有未解決的 HIGH 或 CRITICAL、缺少證據或任何平台失敗均阻擋 image-regressions 和發行。查看各架構的 summary.json、inventory.cdx.json、vulnerabilities.json 及 openvex.json。工具的 origins.json 分列重複安裝位置和額外元件。比對 `deploy/tool-extras.lock.json` 的套件、版本、路徑及掃描器辨識的授權。setuptools 內附模組、fast-uri 基準測試描述檔與本地工具根目錄分開列管。更新時對照上游原始套件及授權條款，禁止直接以新掃描覆寫審查紀錄。

## 驗證發行物

發行物由 `.github/workflows/release.yml` 在推上版本 tag 時於 GitHub Actions 建置，不在維護者的電腦上打包。每個 Release 附上 zip、zip 內同樣附帶的 CycloneDX SBOM、amd64 與 arm64 各自的工具相依總表和兩份工具映像 SBOM、兩個掃描器各架構的執行檔 SBOM 與 `SHA256SUMS`，每個檔案都有 GitHub 以 Sigstore 簽署的建置來源證明（build provenance）。下載後：

```sh
sha256sum -c vibe-audit-<版本>.SHA256SUMS
gh attestation verify vibe-audit-<版本>.zip --repo chinchiang/MultiAgentBeta
```

第二個指令確認檔案是這個 repo 的 release workflow 從哪個 commit 建置的。工具映像由操作者自己依 `deploy/worker/Dockerfile.tools.locked` 建置，它的 SBOM 是依 Dockerfile 與鎖定檔列出的內容，請用與建置主機相同架構的那一份；不含基底映像本身的作業系統套件。

---

# Security Policy

## Supported Versions

**Security notice**  Use only the published `vibe-audit-0.2.3.zip` from the [v0.2.3 release](https://github.com/chinchiang/MultiAgentBeta/releases/tag/v0.2.3). If unavailable, wait for independent approval and publication. Verify provenance and hashes before extraction. Older releases lack subsequent security fixes.

Only 0.2.3 receives security fixes. Earlier versions are out of support; please upgrade to 0.2.3 before reporting an issue.

| Version | Supported |
| --- | --- |
| 0.2.3 | Yes |
| < 0.2.3 | No |

## Phase 2.7.0 Continuous audits and recovery

Daily schedules target 03:43 UTC for image-audit and 04:17 UTC for dependency-drift after merge to the default branch. Maintainers should check both results and dispatch missed runs manually. Preserve raw evidence, distinguish runtime and build dependencies by package, version and architecture, and review fixes independently. Never hide new findings by expanding a baseline.

- glibc — changes in trixie or trixie-security packages, fixed version or status require review. Once [Debian](https://security-tracker.debian.org/tracker/CVE-2026-146838) confirms a stable fix, pin signed snapshots and both architecture hashes. Rebuild all 16 images and verify loaders, inventories, scans, cross-host builds and integration tests before removing sid inputs and special handling in the same PR. Never switch on version alone.
- SQLite — check compile flags, module registration and table creation against five FTS5 reports. Check modules and functions for the ZIP extension in CVE-2025-70873. Reject untrusted database imports because CVE-2021-45346 concerns damaged databases. An in-memory check cannot rule it out. Keep watching all seven.
- Semgrep — verify wheel publisher and hash, then compare the entire Core directory from the final image, excluding only the three wheel copies of libm, libresolv and libgcc_s replaced by system libraries. Bind the image, wheel and file hashes together. Upstream versions, individual library signatures and advisories remain separate concerns.

### Recovery procedure and limits

1. Pause intake, stop writers and confirm leases have ended. Record commit, image digests, data path and PostgreSQL version. Use a restricted role for `pg_dump -Fc` and capture the data directory, settings and evidence at the same recovery point. Secure keys separately. Encrypt off-site backups and keep a trusted checksum list separately.
2. Verify checksums. Restore into a fresh database with `pg_restore --single-transaction` and a separate data directory. Preserve the original environment. Check settings, jobs, evidence ownership, hashes and a synthetic run before cutover. On failure isolate the failed deployment and pair the previous code with its pre-upgrade backup. Reconcile later writes before replay. Never point an old writer at the upgraded database.
3. Run `bash scripts/recovery-drill.sh` on Linux with complete Git history, locked dependencies and the pinned PostgreSQL image already pulled. The drill restores synthetic 0.2.1 data into separate disposable databases for the current and previous storage implementations. Install GnuPG first. Local runs simulate transport. Keep legacy versions isolated.

Integration CI encrypts each backup with GnuPG AES-256 and a fresh random passphrase. Only ciphertext goes to GitHub Actions artifact storage for one day. After discarding the source cluster and local ciphertext, the runner downloads the archive, checks it against a locally retained SHA-256 digest and decrypts it for a fresh cluster. The artifact service occasionally cannot list an upload in the same second it finished ("Artifact not found"), so a failed first download waits 30 seconds and downloads once more, and only a second failure fails the drill; the wait and the retry count toward the RTO below (usually about 6 seconds). The private passphrase stays on the runner and is discarded after the drill. The job summary records `vibe-audit/recovery-drill/v1`. The recovery point objective (RPO) allows 60 seconds from the quiescent snapshot to simulated loss. The recovery time objective (RTO) allows 180 seconds from loss through download, decryption, data and lease checks, upgrade and rollback verification. Exceeding either limit fails the job. Continuous writes, runner loss, regional key custody, production scale and the complete legacy dependency stack require separate acceptance.

### Cross-host point-in-time recovery and lease contention

Two Linux runners in `integration.yml` work concurrently within one attempt. The recipient creates an ephemeral RSA key pair and shares only its public certificate. The source runs `pg_basebackup` during synthetic writes and archives write-ahead logs (WAL). A WAL-only dispatch precedes the named restore point `drill_cut`. Another insert and deletion of the synthetic run follow it. The drill kills the synthetic controller and worker processes and destroys the original cluster. The source encrypts the staged backup, WAL and evidence using OpenSSL CMS (AES-256-GCM and RSA-OAEP), uploads the ciphertext and removes its local copy before handing over the SHA-256 digest. The public certificate, ciphertext and digest expire after one day. The private key stays on the recipient until cleanup. Rerun both roles together.

The recipient checks the digest, decrypts the bundle, checks the attempt and Linux boot identities and runs `pg_verifybackup`. After replay to the named target it compares committed rows, all application tables and evidence, fences outstanding leases and rejects stale renewals, writes and replay. RPO measures snapshot marker to simulated process loss. RTO measures loss through writable recovery and verification, including encryption and transfer. The artifact service can list the other host's upload while a download the same second answers Artifact not found, so each download of the other host's artifact waits 30 seconds and asks once more after a failed first try, and the drill fails only when the second fails too; the recipient's two waits count toward the RTO. The 60 s and 180 s limits assume synchronized host clocks. Transfer requires the staging area to survive the source database failure. Loss of the entire host before upload, production key custody and rotation, regional failover and production load remain untested. Both virtual machines share the GitHub Actions trust domain.

Local runs need the pinned PostgreSQL image, Linux, OpenSSL 3 and locked dependencies. Run `PYTHONPATH=backend python scripts/pitr-drill.py local` to simulate both roles. Run `PYTHONPATH=backend python scripts/lease-soak.py --seconds 1200 --restart-seconds 120` to race six connections for one task every half second and restart the disposable database after dispatch. P95 and P99 cover lease issuance, claim and dispatch reservation. They exclude restart time, external requests and model calls.

### Recovery checks and release receipts

The drill exercises a PostgreSQL restart, truncated backup, missing, corrupted or substituted evidence and a sent job without a result. Before migration it compares row counts and content digests for every public table. It revokes the outstanding simulated lease after restoration. Neither completed nor uncertain tasks may be dispatched again. This uses isolated synthetic databases. For production, first stop the original controller and isolate old workers. Validate production data and backup retention independently.

All eight runtime receipts use `vibe-audit/runtime-evidence/v1` to bind the commit, source manifest, scanner, inventory, scan and glibc evidence. Role-specific hashes cover tool origins, declared and measured inventories, SQLite, ZAP builds, Semgrep Core and OSV receipts. Release collection recomputes the hashes and requires the pinned Semgrep version with no open advisories. Collection rechecks seven SQLite advisories and stable glibc status. Place the matching `native-advisories.json` in the audit directory root for offline verification. Previously signed releases keep their original format.

## Reporting a Vulnerability

Please do not report security issues through a public issue. Report privately through a GitHub security advisory instead: open the project's Security tab and choose "Report a vulnerability". Include reproduction steps, the impact, and the version and runtime you used. We will respond as soon as we can and credit you once a fix ships. Please do not disclose details publicly before the fix is released.

## Updating dependencies and images

Review dependency-drift and image-audit daily. Check upstream versions, maintenance status, base digests and the Debian snapshot monthly. Triage critical advisories immediately. Update pins, locks and recipes in one PR, review new dependencies, rebuild supported architectures and pass package, integration and regression checks before release. The build backend matches the tool build lock. For editable installs, install the runtime and build locks with hashes first, then run `python -m pip install --no-build-isolation --no-deps -e .`.

`python scripts/dependency-drift.py --advisories` checks eight Python/npm locks plus Cargo.lock and maturin.txt for the base2048 build. Exit 1 indicates unaccepted advisories. Exit 2 indicates an incomplete check or invalid exception. Exceptions apply only to this check and require PR review. Key ACCEPTED by (advisory ID, ecosystem, package, pinned version) with owner, reason and expires (exclusive UTC date). The report lists each advisory's fixed versions from OSV that are newer than the pin; when OSV lists one newer than the pin, the record must also state `fix_blocked_by`, what keeps the upgrade from being made, or the check exits 2. A record that matches no current advisory also makes `--advisories` and the full report exit 2. Review and remove exceptions on expiry or when a fix ships. Offline OSV data needs a timezone-aware download time within seven days. Refresh with `python scripts/provision-offline-db.py DIRECTORY` and verify the manifest again. Acquisition time cannot establish upstream freshness.

image-audit.yml runs on native amd64 and arm64. After the same builds, rerun from the Linux project root with a fresh output directory. The audit binds observed inventories and vulnerability reports to image IDs and records database time. It compares declared PyPI, npm and Debian names and versions for the tools image. Review additional packages, including base and bundled dependencies. The Dockerfile checks Node itself. A Trivy database older than 48 hours, incomplete evidence, missing declared packages or HIGH/CRITICAL matches block releases. Multiple packages can match one advisory. Assess reachability separately.

```sh
python scripts/image-audit.py --refresh --cache ../trivy-cache ../image-bills worker=vibeaudit-worker:audit gitleaks=vibeaudit-gitleaks:audit osv=vibeaudit-osv:audit tools=vibeaudit-tools:audit tools-node=vibeaudit-tools-node:audit
```

Administrators can create the release environment with `python scripts/release-environment.py OWNER/REPO --create --reviewers ID1 ID2`. Only v* tags are allowed. Supply two distinct numeric GitHub user IDs. Pass only OWNER/REPO for read-only checks. One reviewer other than the initiator must approve. Administrators cannot bypass protection. Pull requests to main also require one approval and dismiss stale approvals. Version tags matching v* cannot be updated or deleted. Version tags trigger read-only CI, image audits and read-only packaging. The release job skips checkout and verifies the checksum manifest digest, file names and contents before attesting and drafting. Review audit artifacts and integration results for the same commit before manual publication.

The PR job `dependency-regressions` checks newly introduced pins against OSV in one pass, including changes of version, lock location or direct dependency status; an upgrade that still carries an advisory fails too. Only an exception in `ACCEPTED` of `scripts/dependency-drift.py` for that exact advisory, ecosystem, package and version, and not yet due, is skipped: another advisory on the same version still fails, and an expired exception stops the check. The full audit still covers existing pins. Image checks require base packages, language results, scanner binaries and Go module evidence. Review required packages in `scripts/image-audit.py` on base and scanner updates.

The `-tools-{arch}.cdx.json` file is the aggregate input list. Use `-tools-python-{arch}.cdx.json` and `-tools-node-{arch}.cdx.json` for individual images on amd64 and arm64. CI checks each inventory and runtime separation.

The reviewed index and platform digests are in `deploy/base-images.lock.json`. Run `python scripts/check-base-images.py --upstream` and `python scripts/check-debian-security.py` before updates. Weekly dependency checks run both. For a candidate, update the index, platform digests, Dockerfiles, workflows, setup instructions, snapshot and corresponding pins together in a PR. Rebuild both architectures and verify actual images before retiring any findings.

Every PR runs `image-regressions` against the base commit's `deploy/debian-packages.lock.json` per architecture. Only reductions are allowed. The initial migration compares against `docs/phase-2-5-advisories.csv`. Only existing HIGH combinations of advisory ID, image role, package and version may pass. New combinations, CRITICAL matches, missing packages or an incomplete architecture fail the check. Remove resolved combinations from the reviewed baseline after remediation to prevent reintroduction. Scheduled, manual and release runs still block on every HIGH or CRITICAL. Inspect `regressions`, `pr_blocked` and `release_blocked` in `advisory-diff.json`.

## External images and tool inventory

Phase 2.6.8 audits upstream and runtime images separately. Both must pass. Upstream reports are in upstream/ and runtime reports in each tool directory. Rebuild both images per docs/LINUX_SETUP.md and regenerate the runtime configuration. ZAP uses headless Java 21, the Python supervisor and selected add-ons including mandatory callhome under network isolation. Browser and desktop tasks are unsupported. Semgrep checks both build provenance claims against a pinned revision. On arm64 four packages require SHA-256 and native Alpine signature verification. Build claims and local labels cannot authenticate the publisher.

Run `python scripts/external-audit.py semgrep amd64 ../semgrep-bills --cache ../trivy-cache` at the project root. For ZAP use `zap` and a separate directory. Select `arm64` on native arm64 hosts. Use fresh output directories. After fetching the index, manifest, image and databases online, Trivy reads an archive offline without executing the scanned image. Check `deploy/external-images.lock.json`, repository, index, platform and configuration digests. These checks cannot authenticate the publisher. Signatures remain unverified pending separate review of upstream signing evidence.

No HIGH or CRITICAL findings are approved for external images. Any unresolved HIGH or CRITICAL in a production image, missing evidence or failed platform blocks image-regressions and release. Review summary.json, inventory.cdx.json, vulnerabilities.json and openvex.json per architecture. Tool origins.json separates repeated installations from additional components. Check package, version, path and detected license against `deploy/tool-extras.lock.json`. Vendored setuptools modules, fast-uri benchmark metadata and the local tool root are recorded separately. Verify original packages and license terms before updating the register. Never replace reviewed records automatically from a fresh scan.

## Verifying a Release

Releases are built by `.github/workflows/release.yml` in GitHub Actions when a version tag is pushed, not packaged on a maintainer's machine. Each release carries the zip, the CycloneDX SBOM it also holds, the aggregate and both runtime SBOMs for each of amd64 and arm64, per-architecture executable SBOMs for both scanners and `SHA256SUMS`, and every file has build provenance signed by GitHub through Sigstore. After downloading:

```sh
sha256sum -c vibe-audit-<version>.SHA256SUMS
gh attestation verify vibe-audit-<version>.zip --repo chinchiang/MultiAgentBeta
```

The second command confirms the file was built by this repository's release workflow and names the commit. The operator builds the tool image from `deploy/worker/Dockerfile.tools.locked`; use the SBOM for the architecture of the machine that builds it, which lists what that Dockerfile and its locks install, not the base image's own operating system packages.
