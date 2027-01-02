# Phase 2.5 已知安全風險清理與發布驗收

## 0.2.3 第三方工具與剩餘風險

升級前停止派送並依 SECURITY.md 備份。重建兩架構的映像與設定，停用舊的設定副本。ZAP 使用 `2.17.1-src2`，設定工具會檢查替換清單摘要。標籤為自述，發行時另驗逐檔摘要、編譯類別路徑、載入紀錄、離線報告及雙主機重建。保留第 231 號 PR 歷史基準，當次狀態以該提交的 runtime 收據為準。

- ZAP 的 [Commons Lang](https://security-tracker.debian.org/tracker/CVE-2025-48924) 以 trixie 2.6-10+deb13u1 替換。兩個無獨立簽章的 Maven 輸入仍核對原封存檔，編譯及執行時改用 Debian ezmorph 1.0.6-4 及 JSON-lib 2.4-3.1。JSON-lib 3.x 改用不同命名空間，因此在 bookworm 的 2.4 原始碼回移[上游修正](https://github.com/kordamp/json-lib/commit/a0c4a0eae277130e22979cf307c95dec4005a78e)，離線重編 JSONTokener。兩套 Debian 索引取自 20261220T000000Z 簽署快照。原始命中保留，掃描器不再回報時仍核對替換收據。
- 57 組 Maven 原始輸入逐檔比對。21 份未綁定發布者的 SHA-2 簽章每次以 `deploy/maven-continuity.asc` 與鎖定指紋重驗。公鑰取自 keys.openpgp.org 與 Ubuntu 金鑰伺服器，僅證明連續性。另有 10 份 SHA-1、1 份過期及 2 份缺簽章。維護者更新時另查金鑰歸屬、到期及撤銷。不得將這些算成完整發布者認證。
- Commons Configuration 1.10 僅供隔離工具使用，啟動器只接受固定參數及工作台產生的計畫。保留容器記憶體、網路與時限控制。仍須遷移使用端至 2.x 並驗收外掛，CVE-2025-46392 保持待查。
- Debian gcc-14 同時產生 libgcc 與 libstdc++。七項 C++ 公告只在匯出檔案中唯一的 libgcc_s.so.1 符合同架構 14.2.0-19 簽署套件摘要時，對 libgcc-s1 判為不受影響。libstdc++6 與其他內嵌副本獨立評估。保留 glibc、libstdc++、OpenSSL、XZ 暫編公告及 unixODBC 未排除的風險。每次核對 trixie 狀態，更新需重驗雙架構。未觀測到呼叫不構成排除證據。
- `deploy/runtime-risks.csv` 的負責人及期限不展延。中風險及未知項目自 2027-01-24 UTC、低風險自 2027-03-25 UTC 起若仍待查即阻擋發布。保留 Semgrep 內嵌函式庫與 SQLite 的獨立追蹤。
- SQLite 3.55.0 已是上游最新版，下列公告尚無修正版。`check-debian-security.py --sqlite` 監看 15 項公告：八項 FTS5、一項 FTS3／FTS4（CVE-2026-162307）、兩項與 R-Tree 有關（CVE-2026-162305、162672）、兩項舊公告，以及兩項已審查的曝險。自建版本未啟用 FTS3、FTS4、FTS5 與 R-Tree（依 #330 拿掉 `SQLITE_ENABLE_RTREE`），以相同編譯選項建置的探測程式回報 `no such module`，因此 CVE-2026-162306、162307 與 162305（R-Tree）不受影響。CVE-2026-162672 經由 trigger 寫入 shadow table，公告點名的是 FTS4、FTS5 與 R-Tree 的 shadow table；這三者和同樣有 shadow table 的 FTS3 都沒有編譯進去，所以也不受影響。FTS3、FTS5 的公告只在追蹤器的說明仍然提到該模組時才成立；CVE-2026-162305 與 162672 則記下審查時的說明全文，說明有任何改動，即使仍然提到 R-Tree，都要求重新審查。內建的 JSON 表值函式與生成欄位仍有編譯進去，CVE-2026-162312（JSON）與 162442（生成欄位的無限遞迴）會影響這個版本。兩者都需要攻擊者選定的 SQL 或資料庫檔，工具映像只開啟工具自己建立的資料庫、只執行工具自己寫的 SQL，因此登記為受影響但已審查，等上游發布修正版後升級。上述判斷只針對 tools-python 自建的 SQLite。tools-node 另外內嵌兩份 SQLite（#339）：Node 24.24.0 的 `node:sqlite`（3.54.1）與 libsql 0.5.29（3.45.1，經由 promptfoo 0.126.0 → `@libsql/client` 0.18.0 帶進來），兩者都編入 FTS3、FTS4、FTS5、R-Tree 與 geopoly，也都有 `load_extension`；libsql 另有能讀取檔案系統的 `fsdir` 與 `readfile`，以及能寫入檔案的 `writefile`。`probe-candidate.py node-sqlite` 在兩個架構量測它們的版本、編譯選項與模組，`deploy/runtime-components.lock.json` 的 `embedded_sqlite` 鎖定量測結果，升級或改變就要求重新審查。這兩份都比自建的 3.55.0 舊，所以追蹤器裡每一個 SQLite 公告，只要仍然 open，或要到比該份更新的版本才修正，就為它另列一筆「受影響但已審查」，並記下修正的版本（`fixed_in`）；自建 SQLite 的「確認未啟用」判斷不適用於它們。比較時依 Debian 的版本格式取出上游版本：去掉 epoch、Debian 修訂號，以及 `+`、`~` 之後的部分，允許三段或四段數字；解析不了的版本，或已修正卻沒有版本的，一律列出並要求審查，不當成已修正。修正版本為 `0` 表示 Debian 自己的建置從未受影響，照追蹤器的判斷略過；2027-01-02 的 5 筆（CVE-2019-19317、CVE-2019-19646、CVE-2019-19926、CVE-2025-71316、CVE-2026-39113，分別是 `sqldiff.exe`、`sqlar` 等兩份都沒有用到的部分）已逐一確認和這兩份無關。審查的理由是：tools-node 裡沒有任何程式開啟 `node:sqlite`（只有 undici 的 `SqliteCacheStore` 會，而沒有套件使用它）；promptfoo 只開啟它自己在工作容器全新的 tmpfs 裡建立的資料庫，資料表結構來自它的 26 個 drizzle migration，沒有虛擬表，而且只執行它自己寫的 SQL，所以 `fsdir`、`readfile`、`writefile` 與 `load_extension` 都不會被外部的 SQL 呼叫。

## glibc 2.44-7 驗收條件

amd64 與 arm64 均鎖定 Debian sid 20261225T210000Z 快照。以簽署索引獨立核對 libc6 套件，逐一比對八種映像內的函式庫、載入器及實際映射。保留掃描原始命中。[CVE-2026-146837](https://security-tracker.debian.org/tracker/CVE-2026-146837) 的 sid 修補版本為 2.44-7，另兩筆中風險與原高風險公告仍須核對 2.43-10。trixie 狀態、sid 版本或修補資訊改變均須重新審查。控制台第 231 號 PR 的歷史基準仍記錄 2.44-6。

## Phase 2.7.8 供應鏈治理與審查期限

PostgreSQL 的測試與復原工作使用 `scripts/pull-pinned.py`。只有暫時性網路錯誤或限流才在 ECR 與 Docker Hub 之間切換，兩者使用相同索引摘要。驗證本機倉庫摘要後以 `--pull=never` 啟動。來源驗證失敗直接停止。歷史 Semgrep 對照映像備援使用 mirror.gcr.io，建置時只替換第一個基底來源。歷史 ZAP 映像備援使用 Docker Hub 的 zaproxy/zap-stable。兩者均固定原始索引摘要。故障演練在 `tests/test_recovery_drill.py`，涵蓋限流、服務不可用、逾時、摘要錯誤與兩端中斷。

Maven 的 57 個原始輸入中，23 個有專案金鑰及 SHA-2 證據，其中 6 個對應 [Brotli4j](https://github.com/hyperxpro/Brotli4j) 擁有者的公開金鑰。另 21 個僅確認同一把金鑰簽署，10 個使用 SHA-1，1 個使用到期金鑰，2 個缺簽章。SHA-1 分類優先。執行 `python scripts/verify-maven.py --cache DIR --continuity-keys KEYDIR` 可離線重驗。DIR 的 keys 另需 brotli4j，KEYDIR 的金鑰檔名為原始簽章上的 16 位金鑰 ID。驗證使用完整指紋，公開金鑰伺服器不作為身分認證。

隔離測試逐一用空 JAR 取代舊相依，對照組通過。移除 Commons Configuration 或 Commons Lang 後缺少必要類別，移除 json-lib 後自動化失敗，移除 HttpClient 或 ezmorph 後超過 90 秒。升級前須先改寫使用端並重驗報告與逾時行為。

每次稽核重新檢查映像完整檔案清單。只有確認指定獨立工具及多功能替代工具均缺席，才將相應 coreutils 及 bzip2recover 公告標為不受影響。檔案重現即撤銷判定。中風險與未知的初次審查期限為 2027-01-24，低風險為 2027-03-25。以 UTC 日界計算，逾期仍待查的項目阻擋正式發行。更新日期需審查 `deploy/runtime-risks.csv` 的差異。

控制台「供應鏈治理」內建第 231 號 PR 的基準及本版期限。從映像稽核產物載入 `governance.json` 可篩選最新資料。匯入只在瀏覽器內操作，未驗證來源證明，不能取代發行驗收。

## Phase 2.7.7 元件替換與漏洞適用性

ZAP 仍需 Commons HttpClient 3.1 的介面。建置先驗證原始封存檔，再以固定日期的 Debian 簽署索引下載 `libcommons-httpclient-java=3.1-16`。編譯及執行均使用[回移修補版](https://security-tracker.debian.org/tracker/CVE-2012-5783)。驗收比對套件、JAR、編譯類別路徑和實際載入的 HttpState，並執行離線自動化。保留掃描器依版本產生的原始命中。此變更未遷移至 HttpClient 5。

`scripts/verify-maven.py` 核對 57 個原始 Maven 輸入，包含被替換的原檔。17 個使用 Apache 或 Jackson 官方金鑰清單、固定主金鑰及簽署金鑰完整指紋與 SHA-2 驗證。4 個 SHA-1、34 個未綁定官方金鑰及 2 個缺簽章的輸入仍須審查。離線驗證的快取目錄需要 JAR、分離式簽章及 `keys/{commons,httpcomponents,logging,jackson}`。更新指紋須重新核對上游及撤銷狀態。

映像稽核的 `vex/*.cdx.json` 和發行收據中的 `runtimes[].vex` 以元件參照、映像 ID 及物料清單摘要連結 16 份映像清單。範圍為中、低與未知嚴重度。高風險仍由獨立門檻把關。每份聲明記錄隔離 Python 測試的函式庫映射、指定目錄內的執行檔或 ZAP 載入類別。未觀察到呼叫仍列待查。每日摘要對照 2.7.6 的 38 組待查項目。glibc、SQLite、XZ 及 HttpClient 的 Debian 追蹤狀態變更須重新審查。

ECR 限流時，重試包裝程式僅對 Docker 建置交替使用 Docker Hub。BuildKit 規則精確比對 Python、Node、Go、Rust 的官方映像名稱及索引摘要。既有來源政策、一般拉取、其他映像及非限流錯誤維持原處理方式。

## Phase 2.7.6 剩餘風險與隔離驗收

[第 229 號 PR 的雙架構稽核](https://github.com/chinchiang/MultiAgentBeta/actions/runs/51591773142) 是逐項基準。`deploy/runtime-risks.csv` 依生態系、套件、版本、公告、嚴重度、狀態、修補版本及路徑分組，另記映像與架構的出現次數。222 筆中風險、160 筆低風險、48 筆未知合計 430 筆，含 33 個公告識別碼及 40 組套件發現。新增、升級嚴重度、擴及新映像或修補資訊改變均須重新審查。減少命中不等於已證實修補。每日摘要對照 v0.2.2 簽署收據（206、160、64）及逐項基準。早期收據只有總量，不能推論個別公告移轉。

- 2 組（32 筆）glibc 中風險 CVE-2026-145112、CVE-2026-148716 在 [Debian](https://security-tracker.debian.org/tracker/source-package/glibc) sid 的修補版為 2.43-10。只在實測 2.44-6 投影及來源狀態一致時標為修補。trixie、其他原生公告、SQLite 七項追蹤仍獨立檢查。
- 22 組待確認執行條件、9 組須分辨來源套件與實際二進位檔、3 組為 [XZ 暫編公告](https://security-tracker.debian.org/tracker/source-package/xz-utils)。其餘 4 組是 ZAP 函式庫，其中 Commons HttpClient 3.1 優先評估替換。未證實呼叫路徑的項目持續列管。
- `deploy/zap-maven.lock.json` 對應 30 個直接及 27 個內嵌 JAR。執行 `python scripts/verify-maven.py` 比對 Maven Central，離線副本加 `--cache DIR`。55 份分離式簽章僅固定檔案摘要與自述金鑰 ID。ezmorph 1.0.6、json-lib 2.4-jdk15 缺簽章，所有原作者身分仍待獨立核實。

離線執行 `python scripts/verify-bundles.py RELEASE_DIR JAR ROOTS RELEASE_BUNDLE JAR_BUNDLE TAG COMMIT`。信任根、標籤及提交須獨立取得。兩份來源證明分別涵蓋 14 個發行檔及獨立 JAR。v0.2.2 執行收據的 SHA-256 為 `6d3b6d2af2f39c547265c2f9ff532c4fa58042b2870f8f5af6dbfbbab25918d3`。

跨主機演練使用合成資料，隔離收據保留一天。用 `python scripts/verify-drill.py recovery.json RUN-ATTEMPT COMMIT SNAPSHOT_SHA256` 核對工作流程批次、提交與來源端交接摘要。工具檢查收據一致性，須從受信工作流程取得收據。RPO 60 秒及 RTO 180 秒僅適用演練。正式異地備份、隔離還原端點及正式門檻待提供。

## Phase 2.7.5 持續驗收

每日與 PR 映像稽核依 `deploy/runtime-components.lock.json` 比對八種正式映像的雙架構收據。基準來自 `9aa60fe`、`5cb9421` 兩輪稽核。更新時須重新檢查上游來源、雙主機重建結果與逐檔差異，交由獨立審查者核准。ZAP 記錄來源提交、封存檔、編譯類別路徑、30 個函式庫、9 個附加元件及 27 個內嵌 JAR。雜湊可偵測替換，無法單獨證明每位上游作者的身分。

GitHub Actions 摘要分列原始與未處理的高風險數。glibc 需有修補套件及實際載入證據。SQLite 持續檢查 FTS5、zipfile 和編譯選項，仍限使用可信資料庫。公告範圍或穩定版來源異動須重新審查。v0.2.2 收據未含 Semgrep Core 逐檔清單及 SQLite 模組與 zipfile 函式欄位，無法回溯證明這些項目。

在可信標籤的乾淨工作樹設定 `export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"`，執行 `python scripts/verify-release.py release sha256:<digest>`，離線核對 ZIP、11 份軟體物料清單（SBOM）、執行收據及校驗碼。每日演練使用鎖定摘要，發行使用跨主機重建的 ZAP 摘要。只有獨立核准後的發行工作能簽署，該工作只下載發行檔與獨立的 JAR，並在建立草稿前逐檔驗證來源證明。

## Phase 2.6.18 公開發行驗收

[0.2.2](https://github.com/chinchiang/MultiAgentBeta/releases/tag/v0.2.2) 於 2026-12-24（臺灣時間）發布，提交為 `20a573d8558d864b967915ffa97edff12ac7b6c9`。[發行工作流程](https://github.com/chinchiang/MultiAgentBeta/actions/runs/51441778803) 經獨立核准後簽署。下方較早的阻擋判定僅適用當時的建置。

從公開網址下載的 14 個檔案與核准前逐位元組一致。已核對 SHA-256、提交、標籤與簽署流程，11 份 CycloneDX 清單與 ZIP 內副本一致。另驗證自主建置的 ZAP Core JAR。16 份映像收據保留 glibc 原始命中，未解決 HIGH、CRITICAL 均為零。

乾淨目錄安裝通過。Chromium 合成示範如預期顯示未完整完成。回環 API 測試驗證七份證據及 Markdown、JSON、SARIF 匯出。回復演練在隔離目錄拒收無效清單，切回已核對的同版副本並重跑瀏覽器測試。未測試付費模型、正式資料庫降版或跨版本回復。

## Phase 2.6.16 正式映像的 glibc 驗收

八種映像各在 amd64、arm64 從固定的 Debian sid 二進位套件 libc6 2.44-6 離線替換所需檔案。其餘基底沿用 trixie，混用發行版須重新驗證相容性。這項建置未自行編譯 glibc。

Trivy 依 Debian 13 比對的 HIGH 原始結果保留。只有 [Debian 公告](https://security-tracker.debian.org/tracker/CVE-2026-146838) 的 sid 修補狀態、簽署索引、套件雜湊、匯出的函式庫、實際載入器及映像身分均吻合，才將該映像唯一符合的紀錄標為已修補。缺證、重複命中或其他未解決的 HIGH、CRITICAL 均阻擋發行。更新 sid 版本時重新審查兩種架構。

## Phase 2.6.15 純文字建置與發行資格

PyRIT 1.1.0 的上游 wheel 與原始中繼資料均依雜湊驗證。文字建置僅修改 METADATA 與 RECORD，將 Pillow、ReportLab 的相依條件改為本地選用項目 vibeaudit-media。建置不啟用該項目，不提供媒體功能。建置與執行均拒絕這兩個套件，斷網執行 pip check。上游版本繼續接受 OSV 稽核。

每次 PR 與每週執行 python scripts/check-debian-security.py --sqlite，核對 [SQLite 來源公告](https://security-tracker.debian.org/tracker/source-package/sqlite3)。同版 Debian sid 是變動訊號，無法證明自主建置已套用 Debian 修補。追蹤五項 FTS5 公告與兩項舊公告。來源版本、未解決清單或狀態改變時重新審查。保留實際載入與停用 FTS5 的檢查。

[glibc 公告](https://security-tracker.debian.org/tracker/CVE-2026-146838) 在 trixie 仍未解決。僅於隔離試驗從已簽署的 Debian 快照解開 libc6 2.44-6。用獨立載入器驗收 PyRIT、SQLite、OpenSSL 與 ODBC。這不涵蓋原始碼重建、JRE 或全部執行環境，不可將 sid 套件直接混入正式映像。

ZAP 收據連結 30 個函式庫、9 個附加元件與 27 個內嵌 JAR。七個附加元件使用已簽署提交中的清單，另兩個核對 GitHub 歷史發行資產摘要。摘要比對無法替代個別廠商的簽章。稽核比對雙架構八種映像的 SBOM、弱點報告及映像 ID。發行流程核對來源提交和清單後，將 runtime.json 納入雜湊與簽署範圍，逐檔驗證簽署工作流程、提交及標籤。PR 收據未簽署。

## Phase 2.6.14 原生相依與來源驗證

Python Tools 與重建用 PyRIT 使用同一份 SQLite 3.55.0 編譯配方。前三項公告 CVE-2026-119373、119374、119379 的受影響版本早於 3.54.0，119586 涉及舊版命令列。映像不含 SQLite 命令列、session 或 FTS5。[154739](https://security-tracker.debian.org/tracker/CVE-2026-154739) 和 [154740](https://security-tracker.debian.org/tracker/CVE-2026-154740) 仍影響啟用 FTS5 的 3.55.0。檢查載入位置、摘要、編譯選項、讀寫與 FTS5 拒絕，保留 sqlite.json 與 measured.cdx.json。另追蹤上游公告，Trivy 無法單靠 Debian 清單辨識自建函式庫。

PyRIT 僅支援工作台純文字流程。建置仍依上游鎖定 Pillow 與 ReportLab，最終映像排除兩者及 Pillow 原生函式庫。保留建置期 OSV 檢查與 pypdf 文字擷取驗收。更新既有設定前重新佈建及驗收。

[glibc 修補](https://github.com/bminor/glibc/commit/622b721b2376ca512bcc4e671c26f1de9555d9a8) 調整兩份字元對照表。映像排除對照表、轉換模組、yi_US 與語系封存檔，因此直接回移不會改變這些映像的內容。Debian sid 的 2.43-10 跨發行版，musl 需重新驗證原生 wheel 與 JRE。保留 trixie 公告與發行阻擋。

正式 ZAP 驗證來源與清單提交、比對發行內容並固定重建 JAR 摘要。附加元件和第三方 JAR 仍由上游供應。Semgrep 驗證 PyPI wheel。舊 OCI 的漏洞與簽章只供歷史對照，另以 python scripts/verify-publishers.py --historical-oci 查核。標籤發行不執行舊 CLI。發行簽署仍需跨主機驗證與人工核准。

## Phase 2.6.13 正式掃描與發行條件

新佈建採用 Semgrep Core 1.190.0。舊映像只供離線對照，既有設定須重跑佈建與整合測試。先驗證 wheel 發行者，再依雜湊建置。五組案例核對完整規則 ID、位置、訊息、嚴重度、錯誤類別、掃描檔案、版本及結束碼。範圍限工作台的三條規則。正式映像的 PyPI 清單只接受 semgrep，保留 OSV 及映像檢查。七項公告的處置是移除相依。歷史映像仍受影響。

ZAP 候選從已驗證提交的固定封存檔離線編譯。核對頂層類別與資源，記錄編譯器、來源、類別路徑與 JAR 摘要。仍使用上游函式庫與附加元件。發行流程僅在人工核准後為重建 JAR 簽署本專案的建置證明。正式 ZAP 的發行者驗證仍須通過。

[SQLite 3.55.0](https://sqlite.org/changes.html) 僅供 PyRIT 隔離測試。保留原映像的 SQLite、[Pillow 公告](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9) 與 glibc 檢查。文字 PDF 路徑禁止載入 ImageMath。發行前四個角色在各架構的兩個主機各離線組裝兩次，映像與正規化 SBOM 必須一致。

#208～#221 保留供追溯。以一支對 main 的整合 PR 重新查核所有變更，待必要檢查與獨立審查通過並人工合併後，才結束被取代的 PR。以下為歷史紀錄。

## Phase 2.6.12 原生工具與跨主機驗收

Semgrep 候選只使用通過 PyPI 來源驗證的雙架構 wheel 內原生 Core 與隨附函式庫，保留套件中繼資料。啟動器使用原生實驗性 scan。斷網測試驗證沒有安裝 Python CLI、MCP 或 wcmatch。這項變更僅涵蓋候選映像。正式 Semgrep 仍須處理五項 MCP 與兩項 wcmatch 公告，platform 應於 2026-12-29 UTC 前依 #220 的公告收據複查。

ZAP 候選以 GitHub 驗證的 zap-admin 提交固定更新清單，核對 Linux 發行檔和三個附加元件，並逐位元比對 Core 選用的 101 個檔案。另驗證原始碼提交。發行標籤未簽署，尚無建置證明將二進位檔連回該提交。保留正式發行者驗證。

Schemathesis 獨立映像加入正式配置、原生雙架構稽核與整合測試。重新建置後須重新產生部署設定。pyrate-limiter 4.5.0 匯入時會載入 SQLite。僅在 Schemathesis 映像內核對上游檔案雜湊，將匯入延後到選用 SQLite 後端時，更新 RECORD 並將變更雜湊記入 /usr/share/doc/pyrate-limiter/local-changes.json。此映像僅支援記憶體限流。以斷網 HTTP 範例、實際請求與 JUnit 報告驗收。PyRIT 仍需 Pillow 與 SQLite。所有正式映像保留既有 glibc 及公告檢查。候選工作流程每架構使用兩個不同開機識別碼的執行器，各自連網準備固定輸入，從本機 OCI 輸入停用網路及快取組裝兩次，比對四份映像與清冊。驗收範圍不含在斷網環境從原始碼編譯全部上游套件。

## Phase 2.6.11 候選建置

在原生 amd64 及 arm64 執行 `python scripts/rebuild-candidate.py ROLE scratch/rebuild/ROLE`，將兩處 ROLE 換成 semgrep、zap、schemathesis 或 pyrit。每次使用新的輸出目錄。候選流程只讀取原始碼，建置時下載固定輸入，兩次停用快取，以固定時間輸出，比對映像 manifest、設定、各層與 CycloneDX 元件身分、路徑及雜湊。檢視兩份漏洞報告與 probe.log。掃描及功能測試斷網。通過比對僅表示該次同機重建一致，仍須獨立離線重建及安全審查。

Semgrep 改用雙架構 manylinux wheel，採用現有 Debian Python 基底。安裝前以 PyPI 證明驗證發行儲存庫，固定 SHA-256 並移除 MCP 用戶端 OAuth 模組。ZAP Core 及三個額外附加元件以 SHA-256 固定，只複製九個指定附加元件。Core 的 GitHub 建置證明查詢回傳 404。兩者均未取代正式映像。Schemathesis 不含 PyRIT、Pillow 或 ReportLab。PyRIT 仍直接需要後兩者，初始化會開啟 SQLite。文字 PDF 測試與 MiniZip 符號搜尋無法排除其他路徑。候選檢查不授予發行許可。

候選鎖定檔須納入 OSV。Semgrep 1.190.0 要求 mcp==1.29.0 及 wcmatch~=8.3。前者命中五項公告，後者 8.5.2 命中兩項，修補版超出宣告範圍。移除 OAuth 模組未涵蓋所有公告。platform 於 2026-12-29 UTC 前依 PR 的 dependency-regressions 收據複查，上游修補、鎖定檔或執行路徑變更即重驗。維持阻擋。

## Phase 2.6.10 來源驗證與風險處置

2026-12-23 仍阻擋發行。發行前以同一組固定索引摘要、來源儲存庫、簽署儲存庫及 SLSA v1 條件，先查 GitHub，再用 [gh 的 OCI 選項](https://cli.github.com/manual/gh_attestation_verify)取回證明。兩個索引皆為 GitHub 404、OCI 無證明。兩處共用簽章信任根。缺件、逾時或驗證失敗且無另一份有效證明時停止打包。

[#218 雙架構稽核](https://github.com/chinchiang/MultiAgentBeta/actions/runs/51261391495)上游 1,579 筆 HIGH 或 CRITICAL 共 536 個公告。1,559 筆在執行映像 SBOM 找不到同名套件，18 筆版本不同，2 筆 MCP 同版。ZAP 上游各架構 13 筆重大命中共 9 個公告。其中 zlib1g 換版，仍須檢查[內嵌 MiniZip](https://security-tracker.debian.org/tracker/CVE-2023-45853)。執行映像各架構僅 Semgrep MCP 與 ZAP libc6 各一筆 HIGH。libc6 換版仍命中同一公告。

後續每份 external 產物的 risk-register.json 逐筆指向兩層 summary.json，保留目標及執行版本。runtime_match 跨版本比對公告與套件。platform 負責比對兩層清冊與實際呼叫，確認移除 MCP OAuth 模組、斷網及 iconv 限制。清冊缺項無法排除靜態連結或內嵌程式碼。所有紀錄維持待查，不授予例外。[內部風險表](phase-2-6-3-risks.csv)沿用各列負責角色。2026-12-29 UTC 前複查，期限屆滿、上游修補、映像、掃描器、資料庫、入口或控制措施變動即撤銷先前判斷並重驗。Debian 16 筆仍開放，含 glibc 與 SQLite 六筆。Pillow 13.0.0 仍無修補版。沿用下表解除條件。

替代建置候選為 [Semgrep 1.190.0](https://pypi.org/project/semgrep/1.190.0/) 的雙架構 musllinux wheel 與 [ZAP 2.17.1 Core.zip](https://github.com/zaproxy/zaproxy/releases/tag/v2.17.1)。前者仍固定 mcp 1.29.0，後者須另鎖 JRE、附加元件與規則。採用前須驗證發行來源、鎖定所有雜湊、每架構獨立離線建置兩次並比對映像摘要與清冊，再通過工具整合測試。尚未證明可重現。

## Phase 2.6.9 發行阻擋項目與複驗

2026-12-23 依 [#217 稽核](https://github.com/chinchiang/MultiAgentBeta/actions/runs/51232281325) 及上游查詢，維持阻擋。平台維護者逐架構檢閱 exposure.json。上游獨有、共同與執行映像獨有的 HIGH 或 CRITICAL 以公告、套件、版本、嚴重度區分，原始命中及路徑留在兩份漏洞報告。缺少命中不證明不可達。所有既有阻擋繼續生效。

| 項目 | 暴露範圍與證據 | 解除條件 |
|---|---|---|
| MCP CVE-2026-115563 | Semgrep 1.190.0 固定 mcp 1.29.0。執行層移除用戶端 OAuth 模組，保留相依紀錄及警示。僅支援固定斷網掃描。上游層仍含程式碼。 | 改用相容且已修補的 Semgrep，撤除暫時措施，驗證雙架構掃描。 |
| glibc、SQLite | CP1255、CP1258 限制持續驗證。Python 工具仍需 SQLite。主機與映像須分開審查。 | Debian 穩定修補、更新鎖定並重掃。 |
| Pillow | PyRIT 與 ReportLab 仍需要 Pillow。文字測試不能排除間接使用 ImageMath。 | 上游修補、重產雜湊、OSV 與工具測試通過。 |
| ZAP | 上游的 9 個重大公告在精簡執行映像未再偵測，上游仍受管制。 | 檢閱兩層 SBOM 與所有命中，更新來源並重新驗證。 |
| 發行者 | 兩個索引的 GitHub 查詢均回傳 404，無法認證簽署者。 | 打包前執行 `python scripts/verify-publishers.py`，逐一驗證固定 OCI 索引的 GitHub 簽署 SLSA v1 建置證明。其他信任來源須先審查並實作對應驗證。 |

發行維護者須確認來源證明、必要檢查與獨立核准。查無資料、無權存取或服務錯誤都無法通過簽章查驗。簽署查驗依賴目前的來源倉庫與 GitHub 權限。

## Phase 2.6.7 第三方映像重大公告

[初始清單](phase-2-6-7-critical.csv)記錄 [#215 稽核](https://github.com/chinchiang/MultiAgentBeta/actions/runs/51188320670) 的 29 個重大公告。兩個架構各有 Semgrep 21 次、ZAP 48 次套件命中。三個公告同時影響兩個映像。平台維護者須審查每個架構的 summary.json 內 critical_changes，核對相同公告是否仍為重大、改列其他等級或未再偵測，並另查新增重大公告。未再偵測不證明弱點不可達。保留所有 HIGH 和 CRITICAL 阻擋。

Semgrep 1.190.0 與 ZAP 2.17.1 以多架構摘要固定。部署前須重新拉取並產生執行設定。舊收據只適用原映像。更新後須驗證掃描器輸出、ZAP 自動化工作與隔離清理。

## Phase 2.6.5 Python 工具映像

從鎖定的建置環境複製 Python、工具及必要共用函式庫，保留 14 個 Debian 套件的版本與著作權記錄。對照 #213 的 89 個套件，排除套件管理器、Shell 與 util-linux。僅保留原先已審查的六筆 SQLite 命中作為回歸比較，所有 HIGH 仍阻擋發行。原生 CP1255、CP1258 轉碼必須停用。必須在兩架構重建、比對軟體物料清單（SBOM）並完成工具整合測試。

PyRIT 的文字中繼使用 SQLite，且 PyRIT 與 ReportLab 仍要求 Pillow。Schemathesis 透過 st 執行。兩者暫時共用 Python 映像，分開執行時仍會帶入對方相依。若要再拆分，先各自鎖定完整相依並驗證 Schemathesis 可排除 Pillow。歷史公告表保留原始範圍。

## Phase 2.6.4 glibc 暫時緩解

[CVE-2026-146838](https://security-tracker.debian.org/tracker/CVE-2026-146838) 仍影響 Debian 13 鎖定的 glibc。執行映像不提供原生 CP1255 轉碼模組。CI 在唯讀、斷網環境檢查雙向轉碼不可用及 UTF-8 正常，保留 Python 自身的字元編碼支援。此項措施只縮減暴露面，不涵蓋主機、外部映像或自訂模組。保留套件紀錄、風險追蹤及合併阻擋。待 Debian 發布穩定修補後，更新基底索引、完整套件鎖與版本斷言，雙架構重掃並審查是否移除暫時措施。

## Phase 2.6.3 候選映像與待修項目

[逐筆追蹤](phase-2-6-3-risks.csv)涵蓋 16 筆 Debian 公告及 1 筆 Pillow 公告。下文保留歷史結果。比較 #207 與 [#208 稽核](https://github.com/chinchiang/MultiAgentBeta/actions/runs/51010652308)，相同套件版本增加了 CVE-2026-146838（glibc），涉及 libc6 和 libc-bin。新公告未納入允許集合。追蹤清單的 P1、P2 表示處理優先順序，所有列均待查。映像欄位描述候選佈局，各架構收據才是實際安裝與命中的依據。

Worker 和兩個掃描器共用精簡環境。Tools 仍需 Python 資料庫及影像套件。控制器的 SQLite 另受主機版本影響，請在部署主機檢查 `python -c "import sqlite3; print(sqlite3.sqlite_version)"`。PyRIT 使用記憶體資料庫及文字中繼。CI 驗證實際套件、SQLite 查詢、Pillow 與 ReportLab 基本功能，列出對 ImageMath 的直接引用。無直接引用無法排除間接呼叫。暫不調整 Pillow 鎖定版本。修補後須重建並通過兩架構稽核，審查歷史基準的縮減，重新驗證工具整合。未完成前禁止發行。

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

## Phase 2.6 逐項分流與修補順序

[2026-12-22 分流表](phase-2-6-triage.csv)依 [#205 最終雙架構產物](https://github.com/chinchiang/MultiAgentBeta/actions/runs/50961909520)列出 57 筆 HIGH 與另外追蹤的 Pillow。各架構 250 組公告、映像、套件及版本逐一相符。2026-12-29 前由表中負責角色複查，遇上游修補立即提前。候選修補版本來自 Trivy，尚未完成建置驗收。

| 負責角色 | 證據與下一步 |
|---|---|
| scanner | Go 標準函式庫 28 筆、x/crypto 10 筆、compress 與 x/text 各 2 筆。[Gitleaks](https://github.com/gitleaks/gitleaks/releases/latest) 8.30.1 與 [OSV-Scanner](https://github.com/google/osv-scanner/releases/latest) 2.8.0 當日均為最新正式版。優先檢查新版執行檔的內嵌版本，候選為 Go 1.27.5、x/crypto 0.55.0、compress 1.20.2、x/text 0.41.0。替換時一併更新摘要與模組清單，重新驗證兩個架構。|
| platform | [Python 3.12 slim trixie](https://hub.docker.com/_/python/tags?name=3.12-slim-trixie) 的多架構摘要仍為 `d3483490…70c14`。[Debian](https://security-tracker.debian.org/tracker/) 對 sqlite3 六筆、util-linux 四筆、ncurses、systemd、acl、dpkg、perl 各一筆的 trixie 狀態均為 open。追蹤穩定版更新，有修補後同步檢查基底摘要、快照與鎖定版本。|
| tools | [PyRIT 1.1.0](https://pypi.org/pypi/pyrit/1.1.0/json) 要求 Pillow ≥12.2.0，也依賴 [ReportLab 5.0.1](https://pypi.org/pypi/reportlab/5.0.1/json) 這個已鎖定的版本，後者要求 Pillow ≥9.0.0。`--pillow` 核對兩者的無條件相依。待 PyPI 列出修補版後更新雜湊、重建工具映像並複查。|

**掃描器重建候選版**　保留上表為歷史基準。兩個 `-va1` 映像改由 Go 1.27.5 建置。Gitleaks 更新 x/crypto 至 0.60.0、x/text 至 0.44.0、compress 至 1.20.2，並更新 brotli、rardecode/v2、xz、x/sys 和 x/sync。OSV-Scanner 保留原模組版本。Go 代理伺服器記錄的 Gitleaks 來源為 `8d1f98c7967eb1e79cb44ac6241a124e145d2165`，GitHub 標籤為 `83d9cd684c87d95d656c1458ef04895a7f1cbd8e`。比對只見發行設定與測試符號連結差異。OSV-Scanner 來源為 `5c1b03db0f3b2748c69987dccbe5b360ed0135f7`。

更新時檢閱 `deploy/scanners/locks` 的 go.mod、go.sum 與授權。兩個架構均須以斷網編譯驗證內嵌清單（modules.lock）與執行檔 SHA256SUMS，再比對實際映像。發行 SBOM 只列執行檔與內嵌元件，Go h1 為模組內容校驗值。任何 Go HIGH 或 CRITICAL 都會擋下 PR。若驗收失敗，停用候選映像並還原整組變更，舊映像仍受發行限制。

每次稽核的 `openvex.json` 以映像 ID 列出當次 HIGH 與 CRITICAL，狀態一律為 `under_investigation`。這份紀錄不授予豁免，也不涵蓋僅由 OSV 或 PyPI 回報的公告。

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

[PR #204 最後一次映像稽核](https://github.com/chinchiang/MultiAgentBeta/actions/runs/50945638587)已完成兩個架構的正式建置。逐一核對八份 Trivy 產物，各架構的 worker、tools、Gitleaks、OSV 分別有 51、51、92、56 次 HIGH，CRITICAL 均為 0。兩個架構各自去重的 57 個 ID 均與表中 amd64 的 P1、P2 集合相同。CSV 的 arm64 欄僅保留當時兩個掃描器的紀錄。新稽核另附 advisory-diff.json，將五個映像與這份固定基準比對。任一 HIGH 或 CRITICAL 仍阻擋發行。

[主線整合](https://github.com/chinchiang/MultiAgentBeta/actions/runs/50947725830)在 4d7dcd8 通過 2,266 項，略過一項 Windows 專屬測試。此提交的 OSV 本機重查涵蓋 1,164 筆，僅命中 Pillow。2026-12-22 已建立僅限 v* 標籤的 release 環境，禁止管理員略過。已設定兩名審查者，由發起者以外的一人核准。新版標籤必須重新通過完整公告檢查、兩架構稽核、環境檢查與同一提交的整合工作。

---

# Phase 2.5 security remediation and release acceptance

## Third-party tools and residual risks in 0.2.3

Stop dispatch and back up as described in SECURITY.md. Rebuild both architectures and replace stale runtime profiles. Provisioning checks the replacement digest on ZAP `2.17.1-src2`. Labels are self-reported. Release checks also require file digests, compiler classpaths, class loads, offline reports and cross-host rebuilds. The dashboard retains the historical PR #231 baseline. Use the runtime receipt for the actual commit.

- ZAP uses trixie [Commons Lang](https://security-tracker.debian.org/tracker/CVE-2025-48924) 2.6-10+deb13u1. The two unsigned Maven inputs are still checked against the original archive. Compilation and execution use Debian ezmorph 1.0.6-4 and JSON-lib 2.4-3.1. JSON-lib 3.x changed namespaces. Backport the [upstream fix](https://github.com/kordamp/json-lib/commit/a0c4a0eae277130e22979cf307c95dec4005a78e) to bookworm 2.4 source and recompile JSONTokener offline. Both Debian indexes use the signed 20261220T000000Z snapshot. Retain raw matches and verify replacements even when the scanner stops reporting an issue.
- Compare all 57 original Maven inputs. Recheck 21 unbound SHA-2 signatures against `deploy/maven-continuity.asc` and pinned fingerprints on every audit. These public keys from keys.openpgp.org and the Ubuntu keyserver establish continuity only. Ten signatures use SHA-1, one key expired and two signatures are missing. Recheck ownership, expiry and revocation on updates. These categories remain outside full publisher authentication.
- Isolate Commons Configuration 1.10. The launcher accepts only fixed arguments and the workbench plan. Retain memory, network and timeout controls. Migrate callers to 2.x and retest plugins before closing CVE-2025-46392.
- Debian gcc-14 builds both libgcc and libstdc++. Exclude seven C++ findings for libgcc-s1 only when the sole exported libgcc_s.so.1 matches the signed 14.2.0-19 binary for the same architecture. Assess libstdc++6 and other bundled copies separately. Keep unresolved glibc, libstdc++, OpenSSL, temporary XZ and unixODBC findings open. Check trixie status on each audit and retest updates on both architectures. Absence of observed calls cannot exclude impact.
- Preserve owners and deadlines in `deploy/runtime-risks.csv`. Pending medium and unknown findings block release from 2027-01-24 UTC and low findings from 2027-03-25 UTC. Continue tracking embedded Semgrep libraries and SQLite separately.
- SQLite 3.55.0 is the latest upstream release, and none of these advisories has a fix yet. `check-debian-security.py --sqlite` watches 15 advisories: eight in FTS5, one in FTS3/FTS4 (CVE-2026-162307), two about R-Tree (CVE-2026-162305 and 162672), two older reports and two reviewed exposures. The local build enables none of FTS3, FTS4, FTS5 and R-Tree (per #330, without `SQLITE_ENABLE_RTREE`), and a probe built with the same options reports `no such module`, so CVE-2026-162306, 162307 and 162305 (R-Tree) do not apply. CVE-2026-162672 writes shadow tables through a trigger, and the ones it names are those of FTS4, FTS5 and R-Tree; none of the three is compiled in, nor FTS3, which has shadow tables too, so it does not apply either. The FTS3 and FTS5 advisories hold only while the tracker's description still names that module; for CVE-2026-162305 and 162672 the description is kept as it was reviewed, and any change to it, even one that still names R-Tree, asks for a new review. The built-in JSON table-valued functions and generated columns are still compiled in, so CVE-2026-162312 (JSON) and 162442 (unbounded recursion through generated columns) do reach this build. Both need SQL or a database file an attacker chose. The tools image opens only databases its tools create, with SQL they write, so both are recorded as affected but reviewed until upstream ships a fix. These judgements cover tools-python's self-built SQLite only. tools-node embeds two more SQLite builds (#339): Node 24.24.0's `node:sqlite` (3.54.1) and libsql 0.5.29 (3.45.1, through promptfoo 0.126.0 → `@libsql/client` 0.18.0). Both compile in FTS3, FTS4, FTS5, R-Tree and geopoly and have `load_extension`, and libsql also has `fsdir` and `readfile`, which read the file system, and `writefile`, which writes to it. `probe-candidate.py node-sqlite` measures their versions, compile options and modules on both architectures, and `embedded_sqlite` in `deploy/runtime-components.lock.json` pins what it measured, so an upgrade or change asks for a new review. Both are older than the self-built 3.55.0, so every SQLite advisory in the tracker that is still open, or fixed only in a release later than that build, is listed once more for it as affected but reviewed, with the release that fixed it (`fixed_in`); the self-built SQLite's verified-absent judgements do not apply to them. The upstream release is read from the Debian version without its epoch, Debian revision, or what follows `+` or `~`, as three or four numbers; a version that cannot be read, or a fix with no version, is listed and asks for review rather than taken as fixed. A fixed version of `0`, Debian's word that its own build was never affected, is left out as the tracker says; the five of 2027-01-02 (CVE-2019-19317, CVE-2019-19646, CVE-2019-19926, CVE-2025-71316 and CVE-2026-39113: `sqldiff.exe`, `sqlar` and other parts neither build uses) were each read and do not apply to either build. The review rests on this: nothing in tools-node opens `node:sqlite` (only undici's `SqliteCacheStore` would, and no package uses it), and promptfoo opens only the database it creates itself in the worker's fresh tmpfs, whose tables come from its 26 drizzle migrations with no virtual table, running only the SQL it writes, so no outside SQL can call `fsdir`, `readfile`, `writefile` or `load_extension`.

## Acceptance criteria for glibc 2.44-7

Both amd64 and arm64 pin the Debian sid snapshot 20261225T210000Z. Independently verify libc6 against signed indexes and compare projected libraries, loaders and runtime mappings in each of the eight image roles. Retain raw matches. The sid fix for [CVE-2026-146837](https://security-tracker.debian.org/tracker/CVE-2026-146837) is 2.44-7. The other two medium findings and the original high finding still require 2.43-10 as their fixed version. Changes to trixie status, sid version or fix information require review. The historical dashboard baseline from PR #231 retains 2.44-6.

## Phase 2.7.8 Supply chain governance and review deadlines

PostgreSQL tests and recovery jobs use `scripts/pull-pinned.py`. Transient network failures or throttling trigger retries between ECR and Docker Hub with the identical index digest. Validate the local repository digest before launching with `--pull=never`. Trust failures stop the job. Historical Semgrep pulls can use mirror.gcr.io, replacing only the upstream build stage source. Historical ZAP pulls can use zaproxy/zap-stable on Docker Hub. Both retain the original index digest. Drills in `tests/test_recovery_drill.py` cover throttling, unavailable services, timeouts, digest drift and dual outages.

Of 57 original Maven inputs, 23 have project key and SHA-2 evidence including six signed by the [Brotli4j](https://github.com/hyperxpro/Brotli4j) owner's key. Another 21 have signing continuity only, ten use SHA-1, one has an expired key and two lack signatures. SHA-1 takes classification precedence. Run `python scripts/verify-maven.py --cache DIR --continuity-keys KEYDIR` offline. Include brotli4j under DIR/keys. Name KEYDIR files by the 16-digit issuer key ID. Verification requires full fingerprints. Public key servers cannot establish identity.

An isolated test substituted one empty JAR at a time. The control passed. Removing Commons Configuration or Commons Lang caused missing classes, removing json-lib failed automation, and removing HttpClient or ezmorph exceeded 90 seconds. Migrate callers and retest reporting and timeouts before removal.

Each audit rechecks the entire merged filesystem. Mark coreutils and bzip2recover findings as unaffected only when their standalone tools and multicall alternatives are absent. Reappearance revokes that finding. Initial medium and unknown reviews are due 2027-01-24 and low reviews 2027-03-25, inclusive in UTC. Overdue open items block official releases. Review any deadline changes in `deploy/runtime-risks.csv`.

The console's Supply chain view includes the PR 231 baseline with current review dates. Load `governance.json` from the image audit to filter newer findings. Browser-only imports do not authenticate provenance and cannot authorize releases.

## Phase 2.7.7 Component replacement and applicability

ZAP still requires the Commons HttpClient 3.1 API. After verifying the original distribution, the build substitutes `libcommons-httpclient-java=3.1-16` from a signed Debian snapshot for compilation and runtime. Verify the [backport](https://security-tracker.debian.org/tracker/CVE-2012-5783) using the package digest, JAR digest, compiler classpath, actual HttpState origin and offline automation. Keep the scanner's version-based finding. Migration to HttpClient 5 remains open.

`scripts/verify-maven.py` checks 57 original Maven inputs including the replaced artifact. Seventeen pass SHA-2 verification against Apache or Jackson project keys and pinned primary and signing fingerprints. Four legacy SHA-1 signatures, 34 unbound signers and two missing signatures remain under review. Offline caches need JARs, detached signatures and `keys/{commons,httpcomponents,logging,jackson}`. Recheck upstream identity and revocations before rotating fingerprints.

The audit's `vex/*.cdx.json` and release receipt's `runtimes[].vex` bind to 16 inventories by component reference, image ID and SBOM digest. They cover medium, low and unknown matches. High findings retain a separate gate. Evidence includes library mappings from isolated Python probes, executable checks in selected directories and ZAP class loads. Unobserved calls remain in triage. Daily summaries compare against 38 open package findings in 2.7.6. Changes in Debian tracking for glibc, SQLite, XZ and HttpClient require review.

On ECR throttling, the retry wrapper alternates Docker builds with Docker Hub. BuildKit rules match official Python, Node, Go and Rust names and index digests exactly. Existing source policies, plain pulls, other images and unrelated failures retain their previous handling.

## Phase 2.7.6 Residual exposure and isolated acceptance

The [PR 229 dual-architecture audit](https://github.com/chinchiang/MultiAgentBeta/actions/runs/51591773142) anchors the detailed baseline. `deploy/runtime-risks.csv` groups by ecosystem, package, version, advisory, severity, status, fix and path, retaining target multiplicity per role and architecture. The 222 medium, 160 low and 48 unknown hits cover 33 identifiers and 40 package findings. New matches, severity changes, expanded targets and fix changes require review. Disappearance alone cannot prove remediation. Daily summaries compare the signed v0.2.2 totals (206, 160, 64) with the detailed baseline. The earlier totals cannot identify individual reclassifications.

- Two medium glibc findings (32 hits), CVE-2026-145112 and CVE-2026-148716, were fixed in [Debian](https://security-tracker.debian.org/tracker/source-package/glibc) sid 2.43-10. Require the measured 2.44-6 projection and matching source status. Check trixie, other native advisories and seven SQLite entries separately.
- Keep 22 conditional findings, nine source-to-binary questions and three [temporary XZ entries](https://security-tracker.debian.org/tracker/source-package/xz-utils) under review. The remaining four concern ZAP libraries. Prioritize evaluating migration from Commons HttpClient 3.1. Unproven call paths remain open.
- `deploy/zap-maven.lock.json` maps 30 direct and 27 nested JARs. Run `python scripts/verify-maven.py` against Maven Central or add `--cache DIR` for offline copies. The 55 detached signatures have pinned bytes and claimed issuer IDs. ezmorph 1.0.6 and json-lib 2.4-jdk15 lack signatures. All publisher identities await independent authentication.

Run `python scripts/verify-bundles.py RELEASE_DIR JAR ROOTS RELEASE_BUNDLE JAR_BUNDLE TAG COMMIT` offline. Obtain roots, tag and revision independently. Separate bundles cover the 14 release files and the JAR. The v0.2.2 runtime receipt SHA-256 is `6d3b6d2af2f39c547265c2f9ff532c4fa58042b2870f8f5af6dbfbbab25918d3`.

The synthetic cross-host drill retains its isolated receipt for one day. Run `python scripts/verify-drill.py recovery.json RUN-ATTEMPT COMMIT SNAPSHOT_SHA256` against the workflow attempt, revision and source handoff digest. This checks consistency and requires receipts from a trusted workflow. The 60-second RPO and 180-second RTO apply only to drills. Production off-site backups, isolated restore endpoints and budgets remain pending.

## Phase 2.7.5 Continuous verification

Daily and PR audits compare eight runtime roles on two architectures against `deploy/runtime-components.lock.json`, derived from audits at `9aa60fe` and `5cb9421`. Review upstream sources, cross-host rebuilds and file differences before independent approval of updates. ZAP records the source commit, archives, compiler classpath, 30 libraries, nine plugins and 27 nested JARs. Hashes detect substitution but cannot authenticate each upstream author.

The Actions summary separates raw and unresolved high counts. glibc requires patched package and loaded file evidence. SQLite checks cover FTS5, zipfile and compilation options. Only trusted databases are supported. Changes in advisory scope or stable repositories require review. The v0.2.2 receipts lack per-file Semgrep Core evidence and SQLite module and zipfile function lists, limiting retrospective verification.

In a clean trusted tag checkout, set `export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"` and run `python scripts/verify-release.py release sha256:<digest>` to check the ZIP, 11 SBOMs, runtime receipt and checksums offline. Daily rehearsals use the locked digest. Releases use the cross-host ZAP digest. Only the independently approved release job can sign. It downloads only release assets and the separate JAR and verifies each attestation before drafting.

## Phase 2.6.18 Public release verification

[0.2.2](https://github.com/chinchiang/MultiAgentBeta/releases/tag/v0.2.2) shipped on 2026-12-24 (Taiwan time) from `20a573d8558d864b967915ffa97edff12ac7b6c9`. The [release workflow](https://github.com/chinchiang/MultiAgentBeta/actions/runs/51441778803) signed after independent approval. Earlier blocked decisions below apply to historical builds.

All 14 public assets matched the pre-approval files byte for byte. Verification covered SHA-256, commit, tag and signing workflow. All 11 CycloneDX files matched their ZIP copies. The independently built ZAP Core JAR was verified separately. All 16 runtime receipts retained the raw glibc match with zero unresolved HIGH or CRITICAL findings.

A clean installation passed. The Chromium synthetic demo showed the expected incomplete result. Loopback API tests verified seven evidence items and Markdown, JSON and SARIF exports. In an isolated directory the recovery rehearsal rejected an invalid manifest, switched back to a verified copy of the same version and repeated the browser test. Paid models, production database downgrades and cross-version rollback were outside this test.

## Phase 2.6.16 Runtime glibc acceptance

All eight images project required files offline from pinned Debian sid libc6 2.44-6 binaries on amd64 and arm64. The remaining base stays on trixie. Mixing suites requires compatibility tests. This build does not compile glibc from source.

Keep raw Debian 13 Trivy HIGH results. Mark only a unique matching finding per image fixed after checking the [Debian advisory](https://security-tracker.debian.org/tracker/CVE-2026-146838) for sid, signed indexes, package hash, exported libraries, mapped interpreter and image identity. Missing evidence, duplicate matches and other unresolved HIGH or CRITICAL findings block release. Review both architectures on sid version changes.

## Phase 2.6.15 Text build and release eligibility

Verify the upstream PyRIT 1.1.0 wheel and original metadata by hash. Change only METADATA and RECORD to make Pillow and ReportLab conditional on a local vibeaudit-media extra. Never request this extra or provide media features. Reject both packages at build and runtime, run pip check offline and retain OSV coverage of the upstream version.

On PRs and weekly, run python scripts/check-debian-security.py --sqlite against [SQLite source advisories](https://security-tracker.debian.org/tracker/source-package/sqlite3). The matching Debian sid version signals changes. It cannot prove application of Debian patches to a local build. Track five FTS5 findings and two older reports. Review source version, open set or status changes. Retain mapped library and negative FTS5 checks.

The [glibc issue](https://security-tracker.debian.org/tracker/CVE-2026-146838) remains open on trixie. Extract libc6 2.44-6 from a signed Debian snapshot only for an isolated loader trial covering PyRIT, SQLite, OpenSSL and ODBC. This excludes a source rebuild, the JRE and other runtimes. Keep sid packages out of production.

The ZAP receipt binds 30 libraries, nine plugins and 27 nested JARs. Seven plugins match a catalog in a signed commit. Check the other two against historical GitHub asset digests. Digest matching cannot establish individual vendor signatures. Bind the SBOM, vulnerability report and image ID for eight roles on both architectures. At release verify the source commit and manifest, include runtime.json in checksums and signing, then verify the signing workflow, commit and tag for every published file. PR evidence is unsigned.

## Phase 2.6.14 Native dependencies and provenance

Python Tools and rebuilt PyRIT share the SQLite 3.55.0 recipe. CVE-2026-119373, 119374 and 119379 affect versions before 3.54.0. 119586 concerns the older shell. Omit the shell, session and FTS5. [154739](https://security-tracker.debian.org/tracker/CVE-2026-154739) and [154740](https://security-tracker.debian.org/tracker/CVE-2026-154740) still affect FTS5 builds of 3.55.0. Verify the mapped library, digest, options, read/write and rejection of FTS5. Keep sqlite.json and measured.cdx.json. Track upstream independently of Debian package detection.

Support only the harness text path for PyRIT. Keep Pillow and ReportLab in the upstream build lock and OSV checks. Exclude both and the bundled Pillow libraries from runtime. Preserve pypdf text extraction tests. Reprovision and validate existing deployments.

The [glibc fix](https://github.com/bminor/glibc/commit/622b721b2376ca512bcc4e671c26f1de9555d9a8) changes two charmaps. The images exclude both maps, converter modules, yi_US and locale archives, so a direct backport would leave them unchanged. Debian sid 2.43-10 crosses distributions. Moving to musl requires native wheel and JRE revalidation. Keep the trixie finding and release block.

Production ZAP verifies source and catalog commits, compares distribution files and pins the rebuilt JAR digest. Plugins and third-party JARs still come from upstream. Verify the Semgrep PyPI wheel. Retired OCI findings and signatures are historical comparisons. Run python scripts/verify-publishers.py --historical-oci to check them. Tag builds do not run the old CLI. Signing requires cross-host verification and human approval.

## Phase 2.6.13 Production scanner and release conditions

New profiles use Semgrep Core 1.190.0. Keep the old image for offline comparison only. Reprovision and retest existing profiles. Verify the wheel publisher before the hash-locked build. Five cases compare full rule IDs, spans, messages, severity, error categories, scanned paths, versions and exit codes for the three bundled rules. Permit only semgrep in the runtime PyPI inventory and retain OSV and image checks. Dependency removal addresses seven advisories. Historical images remain affected.

Compile the ZAP candidate offline from a pinned archive of the verified commit. Check top-level classes and resources and record the compiler, source, classpath and JAR digest. Libraries and plugins still come from upstream. Only after human approval can the release job attest the rebuilt JAR under this project's identity. Production ZAP still requires publisher verification.

Use [SQLite 3.55.0](https://sqlite.org/changes.html) only in isolated PyRIT trials. Retain the original image's SQLite, [Pillow advisory](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9) and glibc checks. Reject ImageMath imports in the text PDF probe. Before release require matching image and normalized SBOM identities across two offline assemblies on each of two hosts per architecture for all four roles.

Retain #208–#221 for traceability. Review the combined changes in one PR against main. Retire superseded PRs only after required checks, independent review and manual merge. The following entries are historical.

## Phase 2.6.12 Native tools and cross-host validation

The Semgrep candidate keeps the native Core executable, bundled libraries and metadata from publisher-verified PyPI wheels on both architectures. Its launcher invokes experimental native scan. Offline probes check for absence of the Python CLI, MCP and wcmatch. The production Semgrep image still requires review of five MCP and two wcmatch advisories by platform owners using #220 evidence by 2026-12-29 UTC.

The ZAP candidate pins the catalog from a GitHub-verified zap-admin commit, checks the Linux release and three extensions and compares all 101 selected Core files byte for byte. The source commit is checked separately. The unsigned release tag and missing binary-to-source provenance leave the production publisher gate in force.

The dedicated Schemathesis image joins provisioning, native dual-architecture audits and integration tests. Regenerate deployment configuration after rebuilding. Only the Schemathesis image patches two hash-verified pyrate-limiter 4.5.0 files to defer SQLite imports until the optional backend is selected. RECORD and /usr/share/doc/pyrate-limiter/local-changes.json track the modification. This image supports in-memory rate limiting only. Require an offline HTTP fixture, observed request and JUnit report. PyRIT still needs Pillow and SQLite. Keep production glibc and advisory checks. Two runners with distinct boot identifiers per architecture independently acquire pinned inputs online. Each assembles twice offline without cache from local OCI inputs. Compare all four image identities and inventories. Offline compilation of every upstream package from source remains outside this test.

## Phase 2.6.11 Candidate builds

Run `python scripts/rebuild-candidate.py ROLE scratch/rebuild/ROLE` natively on amd64 and arm64. Replace both ROLE values with semgrep, zap, schemathesis or pyrit and use a fresh output directory. The read-only workflow fetches pinned inputs, builds twice without cache using a fixed epoch and compares manifests, configurations, layers and CycloneDX component identities, paths and hashes. Inspect both vulnerability reports and probe.log. Scans and fixtures run offline. A match covers the same runner only. Independent offline builds and security review remain required.

Semgrep uses dual-architecture manylinux wheels on the existing Debian Python base. Verify the PyPI publisher repository, pin SHA-256 and remove the MCP client OAuth module. Pin ZAP Core and three additional extensions by SHA-256 and copy only nine specified add-ons. GitHub returned 404 for Core provenance. Both production images remain unchanged. Schemathesis excludes PyRIT, Pillow and ReportLab. PyRIT directly requires both libraries and opens SQLite during initialization. The text PDF fixture and MiniZip symbol search cannot exclude other paths. Candidate checks grant no release approval.

Include candidate locks in OSV. Semgrep 1.190.0 requires mcp==1.29.0 and wcmatch~=8.3. MCP has five advisories and wcmatch 8.5.2 has two. Patched versions fall outside the declared ranges. OAuth removal does not cover all findings. Platform owners must review PR dependency-regressions evidence by 2026-12-29 UTC or on upstream fixes, lock or execution path changes. Keep blocked.

## Phase 2.6.10 Source verification and risk handling

Release remains blocked on 2026-12-23. Verify the pinned index, source repository, signer repository and SLSA v1 predicate through GitHub first, then [gh OCI retrieval](https://cli.github.com/manual/gh_attestation_verify). Both indices returned GitHub 404 and no OCI bundles. Both routes share a signing trust root. Missing, timed out or invalid evidence blocks packaging unless the other route verifies.

The [dual-architecture #218 audit](https://github.com/chinchiang/MultiAgentBeta/actions/runs/51261391495) recorded 1,579 upstream HIGH or CRITICAL matches across 536 advisories. The runtime SBOM lacked a matching name for 1,559, showed a different version for 18 and retained two same-version MCP matches. ZAP had 13 upstream critical matches per architecture across nine advisories. Check for [bundled MiniZip](https://security-tracker.debian.org/tracker/CVE-2023-45853) despite the zlib1g change. Each architecture retained one runtime HIGH each for Semgrep MCP and ZAP libc6. The same libc6 advisory persisted across versions.

Each subsequent external artifact includes risk-register.json linking every target to its summary.json entry and runtime versions. runtime_match compares advisory and package across versions. Platform owners must trace calls against both inventories and verify MCP OAuth removal, offline operation and iconv restrictions. Missing names cannot exclude static or bundled code. All records remain under investigation without exceptions. Keep [internal register](phase-2-6-3-risks.csv) owners. Review by 2026-12-29 UTC. Invalidate and reassess on expiry, upstream fixes or changes to images, scanners, databases, entrypoints or controls. Sixteen Debian findings remain open including glibc and six SQLite issues. Pillow 13.0.0 has no listed fix. Apply the exit criteria below.

Candidates include dual-architecture musllinux wheels for [Semgrep 1.190.0](https://pypi.org/project/semgrep/1.190.0/) and [ZAP 2.17.1 Core.zip](https://github.com/zaproxy/zaproxy/releases/tag/v2.17.1). Semgrep still requires mcp 1.29.0. ZAP needs separate JRE, add-on and rule pins. Before adoption verify publishers, pin all hashes, compare image digests and inventories from two independent offline builds per architecture and pass tool integration tests. Reproducibility remains unproven.

## Phase 2.6.9 Release blockers and revalidation

Release remains blocked on 2026-12-23 based on the [#217 audit](https://github.com/chinchiang/MultiAgentBeta/actions/runs/51232281325) and upstream checks. Platform maintainers review exposure.json per architecture. Upstream-only, shared and runtime-only HIGH or CRITICAL matches are keyed by advisory, package, version and severity. Both vulnerability reports retain individual matches and paths. Absence does not establish unreachability. All existing gates remain active.

| Item | Exposure and evidence | Exit criteria |
|---|---|---|
| MCP CVE-2026-115563 | Semgrep 1.190.0 pins mcp 1.29.0. The runtime removes the client OAuth module and retains metadata and alerts. Only fixed offline scans are supported. Upstream layers still contain the code. | Adopt a compatible patched Semgrep, remove containment and verify both architectures. |
| glibc and SQLite | Check CP1255 and CP1258 restrictions. Python tools still require SQLite. Review hosts separately. | Update pins after stable Debian fixes and rescan. |
| Pillow | PyRIT and ReportLab require Pillow. Text tests cannot exclude indirect ImageMath use. | Apply a fixed version, regenerate hashes and pass OSV and tool tests. |
| ZAP | Nine upstream critical IDs were absent from the minimal runtime. The upstream gate remains active. | Review both SBOMs and all findings, update sources and revalidate. |
| Publishers | GitHub returned 404 for both indexes. Publisher identity remains unverified. | Before packaging, run `python scripts/verify-publishers.py` to verify GitHub-signed SLSA v1 build provenance per pinned OCI index. Other trust sources require review and corresponding verification first. |

Release maintainers must confirm provenance, required checks and independent approval. Missing data, denied access and service failures block verification. Verification depends on current source repositories and GitHub permissions.

## Phase 2.6.7 Critical external image advisories

The [initial register](phase-2-6-7-critical.csv) covers 29 critical IDs from the [#215 audit](https://github.com/chinchiang/MultiAgentBeta/actions/runs/51188320670). Each architecture recorded 21 Semgrep and 48 ZAP package matches. Three IDs affected both images. Platform maintainers review critical_changes in each architecture's summary.json for persistent critical findings, severity changes, IDs no longer detected and new critical IDs. Absence from a scan cannot establish unreachability. All HIGH and CRITICAL findings still block release.

Semgrep 1.190.0 and ZAP 2.17.1 are pinned by multi-platform digest. Pull both and regenerate the runtime profile before deployment. Old receipts cover only the original images. Verify scanner output, ZAP automation and isolated cleanup after updates.

## Phase 2.6.5 Python tool image

Copy Python, tools and required shared libraries from the pinned builder. Retain versions and copyrights for 14 Debian packages, down from 89 in #213. Exclude package managers, shells and util-linux. Retain only the six reviewed SQLite matches for regression comparison. All HIGH matches still block releases. Native CP1255 and CP1258 conversions must be unavailable. Rebuild both architectures, compare SBOMs and run the tool integration suite.

The PyRIT text relay uses SQLite. PyRIT and ReportLab still require Pillow. Schemathesis runs via st. Both tools still share an image and carry each other's dependencies. A further split requires separate locked closures and verification that Schemathesis can omit Pillow. Historical registers retain their original scope.

## Phase 2.6.4 temporary glibc mitigation

[CVE-2026-146838](https://security-tracker.debian.org/tracker/CVE-2026-146838) remains open for the pinned Debian 13 glibc. Runtime images omit the native CP1255 conversion module. CI verifies both directions are unavailable and UTF-8 works offline on a read-only filesystem. Python codecs remain available. This reduces exposure within these images only. Hosts, external images and custom modules require separate review. Preserve package records, risk tracking and merge blocking. After a stable fix, update the base index, inventory and version checks, rescan both architectures and review retiring the mitigation.

## Phase 2.6.3 candidates and outstanding fixes

The [risk register](phase-2-6-3-risks.csv) tracks 16 Debian advisories and one Pillow advisory. The sections below preserve historical results. Compared with #207, the [#208 audit](https://github.com/chinchiang/MultiAgentBeta/actions/runs/51010652308) added CVE-2026-146838 (glibc) for libc6 and libc-bin at unchanged versions. This finding remains outside the permitted set. P1 and P2 in the register indicate work priority. All entries remain under investigation. The image column describes the candidate layout. Per-architecture receipts establish actual package presence and findings.

The worker and both scanners share a minimal runtime. Tools still requires Python database and imaging packages. The controller depends separately on the host SQLite version. Check it on the deployment host with `python -c "import sqlite3; print(sqlite3.sqlite_version)"`. PyRIT uses an in-memory database and a text relay. CI checks the installed packages, SQLite queries, basic Pillow and ReportLab operations and direct references to ImageMath. A clean text search cannot rule out indirect calls. Retain the Pillow pin until a fix is available. Rebuild and audit both architectures, review any baseline reductions and repeat tool integration before releasing.

## Advisories and owners

The [register](phase-2-5-advisories.csv) groups Trivy matches by advisory ID. Arrows show candidate fixes. P0 means critical, P1 high with a listed fix and P2 high without one. All block release. Maintainer roles own remediation and the release maintainer reviews it.

| Owner | Original 119 | Current amd64 | Action |
|---|---|---|---|
| platform | 2 P0, 33 P2 | 15 P2 | Review Debian advisories and digests weekly |
| scanner | 60 P1, 2 P2 | 42 P1 | Track upstream releases or reviewed reproducible Go builds |
| tools | 22 P1 | 0 | Mount npm only during builds and track Pillow separately |

**Scanner rebuild candidate**  The table above records the historical baseline. Both `-va1` images use Go 1.27.5. Gitleaks moves to x/crypto 0.60.0, x/text 0.44.0 and compress 1.20.2, with updates to brotli, rardecode/v2, xz, x/sys and x/sync. OSV-Scanner retains its module versions. The Go proxy records Gitleaks at `8d1f98c7967eb1e79cb44ac6241a124e145d2165`, while the GitHub tag points to `83d9cd684c87d95d656c1458ef04895a7f1cbd8e`. Only release configuration and a test symlink differed in the comparison. OSV-Scanner comes from `5c1b03db0f3b2748c69987dccbe5b360ed0135f7`.

Review go.mod, go.sum and licenses under `deploy/scanners/locks` on updates. Verify modules.lock and executable SHA256SUMS by compiling offline for both architectures, then compare actual images. Release scanner SBOMs cover executables and embedded components only. Go h1 is the module content checksum. Any Go HIGH or CRITICAL fails the PR check. If acceptance fails, disable the candidate and revert the changes together. Release restrictions still apply to older images.

On the same database, 63 original IDs left the HIGH/CRITICAL list, 56 remain and OSV-Scanner 2.8.0 adds CVE-2026-97050. Gitleaks 8.30.1 and OSV-Scanner have 41 and 5 embedded Go package matches including shared IDs. OSV needs Go 1.27.5 or later in place of 1.27.3. Both require replacement binaries.

- CVE-2025-7458 affects SQLite 3.39.2 through 3.41.1 and requires arbitrary SQL execution. The old tools image loaded 3.40.1. Untrusted control over SQL was unconfirmed. Debian 13 now loads 3.46.1.
- CVE-2023-45853 concerns MiniZip writes. The old image contained zlib1g. Inventory, Python module and /usr filename checks found no MiniZip but cannot exclude static embedding. The new image uses zlib 1.3.1. Neither critical ID recurred. No exceptions were added.
- PyPI separately lists GHSA-rr9w-vmjp-9cg9 (CVE-2026-137940) for Pillow 13.0.0 with no fix. CI and weekly checks run `python scripts/dependency-drift.py --pillow`. Update the tool lock and hashes, rebuild and rescan when fixed.

## Phase 2.6 triage and remediation order

The [2026-12-22 register](phase-2-6-triage.csv) lists 57 HIGH IDs from [both final #205 inventories](https://github.com/chinchiang/MultiAgentBeta/actions/runs/50961909520) and the separate Pillow advisory. All 250 advisory, image, package and version combinations matched on each architecture. Owners should review by 2026-12-29 or sooner when fixes appear. Trivy fix candidates still require build validation.

| Owner | Evidence and next step |
|---|---|
| scanner | Go standard library 28 IDs, x/crypto 10, compress and x/text two each. [Gitleaks](https://github.com/gitleaks/gitleaks/releases/latest) 8.30.1 and [OSV-Scanner](https://github.com/google/osv-scanner/releases/latest) 2.8.0 were current stable releases. Check replacement binaries for Go 1.27.5, x/crypto 0.55.0, compress 1.20.2 and x/text 0.41.0 as candidates. Update digests and module inventory together and verify both architectures. |
| platform | The [Python 3.12 slim trixie](https://hub.docker.com/_/python/tags?name=3.12-slim-trixie) index still matched `d3483490…70c14`. [Debian](https://security-tracker.debian.org/tracker/) listed six sqlite3, four util-linux and one each for ncurses, systemd, acl, dpkg and perl as open in trixie. Track stable updates and review the base digest, snapshot and pins together when fixed. |
| tools | [PyRIT 1.1.0](https://pypi.org/pypi/pyrit/1.1.0/json) requires Pillow ≥12.2.0 and depends on ReportLab, pinned at [5.0.1](https://pypi.org/pypi/reportlab/5.0.1/json), which requires Pillow ≥9.0.0. The `--pillow` check verifies both unconditional dependencies. Update hashes, rebuild tools and recheck once a fix appears on PyPI. |

Each audit writes `openvex.json` for HIGH and CRITICAL matches by image ID. All statements remain `under_investigation`. They grant no exceptions and exclude advisories reported only by OSV or PyPI.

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

[The final PR #204 image audit](https://github.com/chinchiang/MultiAgentBeta/actions/runs/50945638587) completed both official builds. Across eight Trivy reports each architecture recorded 51, 51, 92 and 56 HIGH matches for worker, tools, Gitleaks and OSV respectively, with zero CRITICAL. Both sets of 57 distinct IDs exactly matched the amd64 P1 and P2 register. The historical arm64 column covers scanners only. New audits include advisory-diff.json comparing all five images with this fixed baseline. Every HIGH or CRITICAL still blocks release.

[Main integration](https://github.com/chinchiang/MultiAgentBeta/actions/runs/50947725830) at 4d7dcd8 passed 2,266 tests with one Windows-only skip. A local OSV recheck of 1,164 pins flagged only Pillow. The release environment created on 2026-12-22 permits only v* tags and disables admin bypass. One of two eligible reviewers must approve independently of the initiator. New tags must pass full advisory checks, both image audits, environment checks and integration at the same commit.
