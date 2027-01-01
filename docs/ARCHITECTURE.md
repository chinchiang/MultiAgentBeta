# 架構與方法論 — 0.2.3

## 控制平面與資料平面

```mermaid
flowchart TB
  subgraph CP["受信任的控制平面"]
    direction TB
    UI["React 控制台<br/>frontend/src"]
    API["FastAPI：session／CSRF／scope<br/>api.py・workspace_api.py"]
    F["進度串流<br/>progress.py"]
    C["指揮與 LangGraph 階段<br/>service.py・workflow.py"]
    MG["模型閘道・每個代理的 profile<br/>stage_answers.py · answers.py · providers.py"]
    G["確定性閘門<br/>policy.py・contracts.py・domain.py"]
    SUP["獨立 supervisor ＋ 持久 lease<br/>worker_runtime.py・lease.py<br/>持有目標憑證・IP 釘選傳輸 target_transport.py"]
    EC["獨立 effect collector<br/>effect_collector.py"]
    R["報告摘要與匯出<br/>api.py · reporting.py"]
    DB[("證據寫入與 job 帳本<br/>store.py・traceability.py")]
  end
  subgraph UT["不受信任的資料與執行區"]
    direction TB
    REPO["受測儲存庫"]
    ST["raw 私密 staging<br/>staging.py"]
    SN["脫敏快照<br/>snapshot.py"]
    LLM["模型端點"]
    SC["唯讀白箱掃描 worker<br/>worker_runtime.py・deploy/scanners"]
    BW["Docker 黑箱 worker（network none）<br/>worker_entry.py・tool_runners.py"]
    T["核准的 staging 目標<br/>或 fixtures/ 合成靶場"]
  end
  UI -->|"建立 session：啟動權杖；其餘 API：cookie ＋ CSRF"| API
  DB -.->|"提交後依 run 通知"| F
  C -.->|"嘗試結束通知"| F
  F -->|"讀摘要，再讀游標之後的事件"| DB
  F -->|"事件與結束狀態"| API
  API -.->|"SSE；控制台收到進度後重新查詢"| UI
  API --> C
  REPO --> ST
  ST -->|"snapshot_source"| SN
  C -->|"run_scanner"| SC
  ST -->|"Gitleaks · path"| SC
  ST -->|"Semgrep / OSV · public_path"| SC
  C -->|"resource_manifest.py"| V["固定映像、規則及 OSV 資料庫"]
  V --> SC
  C --> MG
  SN -->|"只給模型看"| MG
  MG <--> LLM
  MG -->|"模型輸出"| G
  SC -->|"掃描器產物"| G
  C --> G
  G -->|"封存案例"| C
  C -->|"live 模型案例須先經操作者核准"| SUP
  SUP <-->|"Unix socket relay"| BW
  SUP -->|"精確 METHOD/path・身分・IP・預算"| T
  T -.->|"副作用（fixture 路徑）"| EC
  EC -.->|"事件序列與 sink 收據"| SUP
  C --> DB
  SUP -->|"observations"| C
  API --> R
  DB -->|"詳情不驗證，匯出時核對證據"| R
  R --> API
```

### 模組對照

上圖每個節點對應 `backend/vibe_audit/`（或註明目錄）中的程式。兩個區塊就是下文的信任邊界：不受信任區的內容只能以資料形式經過閘門或 supervisor 進入控制平面。README 的「系統架構與流程」以階段為主軸畫出同一個系統。表格最後一列是圖上沒有節點的支援模組。

| 節點 | 實作位置 |
|---|---|
| React 控制台 | `frontend/src`（建置到 `frontend/dist`，由 FastAPI 提供） |
| FastAPI：session／CSRF／scope | `api.py`、`workspace_api.py`、`calibration_api.py`（控制台的校準輪次）；`api.py` 處理 `GET /api/runs/{id}/events` 的 session 與 SSE 格式 |
| 進度串流 | `progress.py` 訂閱通知、讀取事件及判斷結束條件 |
| 指揮與 LangGraph 階段 | `service.py` 派工，`workflow.py` 按 `STAGES` 建圖，`interruption.py` 核對中斷狀態並補存最終結果，`closeout.py` 負責最終存檔與複測回寫 |
| 執行結果、取消與結案清理 | `lifecycle.py` |
| 執行前檢查與快照 | `preflight.py` |
| 掃描與獨立審查 | `whitebox.py` |
| 主張合併與審議 | `adjudication.py` |
| 威脅建模與凍結 | `threat_model.py` |
| 案例設計與封存 | `case_design.py` |
| 核准檢查、派送與工作日誌 | `blackbox.py` |
| 證據完整性與報告歸屬 | `report_stage.py` |
| 模型閘道・每個代理的 profile | `stage_answers.py`（`StageAnswers`：角色由誰回答、答案通過階段檢查才保留、續跑沿用）、`answers.py`（`ModelAnswers`：保留額度、計量、驗證與有界重試、操作者設定的備援）、`providers.py`（`LiteLLMPort`：經 LiteLLM 送出一次，無隱性 fallback） |
| 確定性閘門 | `policy.py`（manifest、whitebox、threat、case 閘門與 `authorize`）、`contracts.py`、`domain.py`；請求規則（header、路徑、身分、執行範圍、來源與請求計畫）在 `request_rules.py`，封存後的 `authorize`、supervisor 與 fixture 序列都比對案例的請求計畫；標準 ID 目錄在 `catalog.py`，目錄與 benchmark 檔案的 JSON schema 在 `schemas.py` |
| 獨立 supervisor ＋ 持久 lease | `worker_runtime.py`、`lease.py`；只依賴標準函式庫的鎖定數值 IP 單跳傳輸與統一憑證遮罩在 `target_transport.py`；origin 與憑證綁定、請求組裝、案例執行與 oracle 在 `adapters.py` |
| 獨立 effect collector | `effect_collector.py`，經 `fixture_protocol.py` 使用 |
| 證據寫入與 job 帳本 | `store.py`、`traceability.py`；`api.py` 匯出時核對證據，失敗回傳 409。`reporting.py` 分別呈現流程、涵蓋程度與證據完整性 |
| raw 私密 staging／脫敏快照 | `staging.py` 建立兩份副本。Gitleaks 讀完整副本，Semgrep、OSV 讀排除機密檔的副本。`snapshot.py` 從完整副本產生脫敏快照 |
| 唯讀白箱掃描 worker | `sandbox.py`、`worker_runtime.py` 的 `run_scanner`、`deploy/scanners/`；掃描器輸入與 provisioning 資源的釘選在 `resource_manifest.py` |
| Docker 黑箱 worker | `container_worker.py`、`worker_entry.py`、`tool_runners.py`、`fixture_steps.py`、`deploy/worker/` |
| 核准的 staging 目標 | 操作者提供；合成目標在 `fixtures/` |
| 圖外的支援模組 | `settings.py`（後端程序的 VIBEAUDIT_* 設定）、`messages.py`（固定英文訊息的中文）、`diagnostics.py`（只寫在本機的失敗原因）、`benchmark.py`（預算對齊的比較基準）、`benchmark_matching.py`（benchmark 發現的盲審比對） |

受信任的控制平面包含操作者設定、模型閘道、supervisor、資料庫與證據寫入器。儲存庫、模型、目標、掃描器產物與報告文字皆屬不受信任的資料。JSON schema 驗證並不保證語意正確。broker 是強制執行點；模型 prompt 不是安全邊界。

API 只監聽 127.0.0.1。瀏覽器透過將啟動權杖——以啟動 URL 的 `#token=…` 片段形式呈現，或以 `VIBEAUDIT_SESSION_TOKEN` 固定——放入 `X-VibeAudit-Token` 傳送到 `/api/session` 來取得 session。之後它會持有 8 小時的 HttpOnly、SameSite=Strict cookie，而其餘所有 `/api` 請求（含讀取）也必須附帶 `X-CSRF-Token`。Cookie 不會依連接埠隔離，因此操作者在同一瀏覽器中開啟的 staging 服務也會收到該 cookie；CSRF token 只存在於工作臺分頁的 port-scoped sessionStorage 中，且 `/api/session` 絕不會把 token 回傳給只出示 cookie 的呼叫方。事件流與報告匯出是透過該標頭取得，而不是透過 EventSource 或普通連結。每個請求都必須帶有允許的 Host，若有送出 Origin 則必須是允許的 Origin。

## 依序執行的方法論

`Engine` 負責組合每個階段需要的儲存、政策與回呼。七個階段各自提供 `execute`，透過執行紀錄交接。階段不得匯入其他階段、`service` 或 `api`。架構測試也檢查函式內的延遲匯入，拒絕套件內的循環相依。工作結案與執行版本在同一交易內更新，工作 ID、執行 ID、案例 ID 和未結案狀態必須全部相符。

1. 凍結原始碼 staging、去識別化（redacted）情境、部署宣告、範圍、預算、profile 與資源版本。記錄省略項目。
2. 探測確切的模型端點。三名獨立 reviewer 各自收到相同的核心問題與原始碼情境。commander 讀過檔名後寫的 focus 只給其中兩位；操作者在 manifest 中排最後的 reviewer 不收 focus，讓至少一份審查不受 commander 左右。靜態掃描器可並行執行；初始 reviewer 看不到掃描器的結論。
3. 封存所有審查、保留聯集、保存個別主張、檢視確切的原始碼參照，並執行至多一輪 challenger。表決無法確立或駁回任何發現；challenger 的質疑同樣不能，它只隨所質疑的發現送給 threat_modeler，讓有疑問的發現被設計成能以案例實測的威脅，由執行結果定案。
4. 建立資產、角色、信任邊界、資料流、威脅與安全需求。由模型衍生的需求保留「衍生」的來源標記。既有控制措施需要證據；未知項目保持可見。
5. 驗證威脅完整性與標準 ID。只編譯可追溯、有範圍限制的 case，並附上 positive control、明確的 oracle、允許的身分與 cleanup。模型設計的 case 只能使用操作者標記 model_selectable 的測試身分，header 值只能取固定詞彙中的單一值、不得列多項或帶 q 參數，且只能用操作者在 allowed_requests[].model_headers 為該 method 與 path 列出的值（預設沒有），header 名稱只有一種拼法、順序固定，因此無法挑選高權限帳號，帶到目標的資訊也只剩少量的選擇空間。cleanup 一律由引擎產生，不採用模型提供的內容。live run 中，模型設計的 case 要等操作者核准這組封存案例（綁定 case 雜湊的收據）後才開始黑箱執行；模型撰寫的本文只送往操作者標 model_body 的允許請求。模型設計的 deny_sensitive oracle 只能允許 401、403、404，所以以 200 送出的洩漏不會判 pass；操作者核准時可逐案確認模型設計的 oracle，複測中只有確認過的 oracle 判 pass 才能把發現改成 resolved_in_retest。
6. 透過不含原始碼的 worker 對外執行。每個請求都檢查 capability、lease、run/case 綁定、method/path、身分、IP 與預算。部署標頭不符時停止該分支。目標 IP 一律不能是雲端 metadata、link-local、unspecified 或 multicast 位址；預檢會拒絕指向本控制台或其資料庫的目標、憑證同時是模型金鑰的測試身分，以及 VIBEAUDIT_TARGET_CREDENTIAL_ORIGINS 沒有把憑證綁定到目標 origin 的測試身分（supervisor 送出前再核對一次）。http_case 依 supervisor 固定的順序，先送 positive control 再送案例本身各一次；黑箱 worker 只拿到送出與判定案例所需的欄位。
7. 評估實際的 observations。區分 pass/fail、inconclusive、blocked、execution_error 與 outcome_unknown。保留證據與反證；只匯出 run 所擁有且經驗證的 artifact。
8. 修復會建立一個新的連結 run，並附帶新的原始碼／部署識別。未知的副作用需要 reconciliation/reset，而不是重播。

標準用於分類威脅與需求；它們不會自動產生合規。內建的登錄檔包含 ASVS 5.0.0、WSTG 4.2、LLM 2026 與 Agentic 2026 的標準條目，附有來源釘選與品質備註。WSTG 重複的來源識別碼會在同一個標準條目中保留兩個子項目。

## 隔離與復原

多個連線同時核發相同工作時，資料庫以冪等鍵（idempotency key）的唯一約束選出一筆工作。工作與租約在同一筆交易內提交。競爭失敗的連線不會取得新租約。工作已送出後若失去執行者，撤銷租約會將未確認結果標成 `outcome_unknown`，禁止自動重送。

`fixture_protocol.py` 管理靶場準備與清理並呼叫 `tool_runners.py`。兩者共用 `fixture_steps.py` 驗證已封存的請求步驟及整理觀察結果。授權期間收到取消訊號或租約撤銷訊號，控制端拒絕放行。已送出而沒有結果的請求保留為結果未知，不能由續跑自動重送。

控制台以 `useRunProgress.ts` 管理事件串流與輪詢。每次只允許一筆更新讀取，讀取期間到達的事件合併成一次後續更新。單次讀取限時 15 秒，失敗後退避至最多 30 秒，切換評估或工作階段失效時終止訂閱與讀取。事件長度超過 65,536 個 UTF-16 碼元時關閉串流，繼續輪詢。

Linux Docker worker 的 whitebox 使用非 root 的 UID 65532，blackbox 使用 UID 65533，並搭配移除的 capabilities、唯讀檔案系統、資源／輸出上限與 network none。Docker daemon 沒有套用 seccomp profile 時，runtime 拒絕使用，並記錄 daemon 啟用了哪些安全選項（AppArmor、user namespace、rootless）；kernel 漏洞仍可能逃出容器。只有 whitebox 會收到不可變的原始碼 staging 掛載；staging 產生兩份副本，只有 gitleaks 掛含機密檔的那份，semgrep 與 OSV 掛不含機密檔的那份（機密檔的判斷與模型 snapshot 相同），被攻破的掃描器只能帶出它讀得到的內容。工具輸出寫入容器內有大小上限的 tmpfs，而非主機目錄。私密的 staging 副本（為掃描器保留儲存庫的機密檔案）會在 whitebox 階段完成時以及每次嘗試結束、blocked、failed 或 cancelled 時刪除；啟動時，磁碟上留下的任何副本都會被移除。恢復執行的掃描會重新 stage 原始碼，且必須與凍結的 intake 完全一致，否則 run 會停止。intake 略過的目錄（建置輸出、相依套件、.git、連結）會記錄為省略項目，因為掃描器和模型都看不到它們；依名稱略過的建置輸出目錄（build、dist、.next）裡若有 snapshot 會讀的檔案，改記為缺口，因為受測儲存庫可以把程式藏在那裡（搜尋有上限，走不完或讀不了也記為缺口）。每個 worker 在主機上的工作目錄會在確認清理後刪除；清理未確認時目錄留給操作者處理，supervisor 結束後，控制器會依這個 run 的全部憑證重新遮蔽留在裡面的 supervisor 紀錄（supervisor 從不持有模型金鑰，目標回顯的模型金鑰只有控制器遮得掉）。兩種 worker 都不會取得 Docker socket 或目標憑證。具特權的操作者分別供應映像與離線資料；掃描絕不會拉取映像或安裝相依套件。

獨立的 Python supervisor 使用 Unix socket relay，並持有目標憑證、IP 釘選的傳輸層與 dispatch 帳本。它能在 controller 失聯後存活足夠久的時間，以撤銷通訊並終止 worker。lease 到期、取消或 controller EOF 會在 process／container 清理之前先撤銷 socket。它不宣稱能復原已經完成的遠端副作用。

PostgreSQL 儲存 job 與 lease 記錄；圖不使用 checkpointer，不寫也不讀 LangGraph checkpoint。Resume 依已儲存的 run 記錄重新啟動，不從圖狀態還原。當有 job 仍處於 sent 狀態、有 worker 等待清理、或某個執行為 outcome_unknown 時，resume 會被拒絕。除此之外，圖會依據已儲存的 run 記錄重新啟動：再次檢查 manifest 政策、已標記完成的 stage 會被略過、中斷的 whitebox 階段會重用輸入雜湊仍與原始碼摘要相符的已封存審查，而 blackbox 會在派發前先對已儲存的 case 重新執行 case 閘門，且只派發尚無執行紀錄的 case 重複項。Job 在 I/O 之前先標記為 sent；彙總結果與已完成的 job 以 atomic 方式一併提交。當機可能留下無害的孤兒 artifact，但無法把不確定的 dispatch 提升為新的隱式嘗試：在重新啟動時，或當某次嘗試在記錄結果前停止時，每個仍標記為 sent 的 job 都會變成一個帶有 gap 的 outcome_unknown 執行，因此匯出會顯示它，而 resume 會拒絕該 run。一份資料目錄與一個資料庫只能有一個控制程序（controller）：engine 在啟動回復之前先鎖住資料目錄（`controller.lock`），使用 PostgreSQL 時再以專用連線取得 session 層級的 advisory lock；第二個程序等待 10 秒後拒絕啟動，不會把前者執行中的 run 改成 incomplete，也不會刪掉它的 staging。資料庫重新啟動、閒置逾時或代理斷線都可能悄悄結束持有 advisory lock 的 session，所以每次寫入 run 或 job 之前、以及連線重連時都會再確認一次；鎖已被別的程序拿走時拋出 `ControllerBusy`，這個程序不再寫入。事件迴圈不做資料庫工作：嘗試中的每次存檔先在事件迴圈上序列化成快照，再交給執行緒寫入，同一個 run 的存檔依序進行，較早的快照不會蓋掉較晚的；API 建立、讀取、start、cancel、resume 與核准 run 時，處理中斷的 run、檢查與存檔都在執行緒中進行，只有登記嘗試、以及改動執行中嘗試的記憶體副本在事件迴圈上。進度串流首次訂閱即讀取。store 提交交易或 engine 結束嘗試時，會在同一程序內喚醒跟隨該 run 的串流。串流在執行緒中先讀摘要，再讀游標之後的事件；閒置時以 15 秒心跳補讀。控制台針對選取的 running／cancelling run 開啟串流，收到進度後重新查詢，並保留 2.5 秒輪詢，查詢失敗時退避至最多 30 秒。某次嘗試的最後一次存檔會在數秒內重試；收尾事件不單獨存檔，與收尾結算、最後一次存檔一起進行，所以資料庫連不上時等待連線逾時的是執行緒，不是事件迴圈；資料庫仍連不上時，最終狀態留在記憶體，下一次 resume、cancel、核准、reconcile 或正常關機時先把它存回去，並先把收尾時沒能結算的 sent job 記成 outcome_unknown；執行期重新確認 advisory lock 只試一次，被別的程序拿走就以 409 拒絕該動作；store 記為 running 卻沒有任何嘗試持有的 run，則比照重新啟動處理成 incomplete。supervisor 區分三種情況：從未送出的請求（連線或位址失敗）沒有任何效果；答案無法回傳的唯讀請求（redirect、壓縮、大小、非 UTF-8、被截斷的內容）是已知的 observation，只會結束其 case；在上述任一情況下會改變狀態的請求則保持 outcome_unknown。HEAD 回應無論其 Content-Length 為何都沒有 body。部署標頭缺失或變更會停止 run，且 resume 會拒絕它。執行與清理各自擁有固定的生命週期識別，兩者都有重播保護。SQLite 與 process_test 用於明確的合成／測試路徑，而非正式環境的隔離。

## 工具與 AI 邊界

ZAP 只執行經審查的 requestor/passive 計畫。Schemathesis 使用明確的 schema 範例。Playwright 使用其 API client。promptfoo 使用本機自訂的 provider／eval 斷言；PyRIT 使用受控制的目標。工具不會自行擴充目標或產生任意程式。它們的 artifact 僅供輔助：安全 oracle 依賴 supervisor 的 observations 與獨立的收執。

內建的 TS Web 與 Python AI 目標是合成且確定性的。AI 試驗會重置 session／fixture 五次。Collector 事件區分 proposed → denied/allowed → invoked → committed；mock sink 收執只證明合成的 sink 效果。通用目標 profile 需要操作者宣告的生命週期步驟，以及另外註冊的受信任 collector 綁定。目標回傳的文字無法註冊綁定，也無法偽造受信任的來源證明。

送往目標的每個請求都依 `request_rules.py` 的請求規則判斷。案例封存時寫進它的請求計畫：案例本身、正向控制與引擎加的 fixture 生命週期，每一步記下方法、路徑、身分、header、本文與來源（模型、操作者或引擎）。封存時以同一套規則產生計畫，案例閘門也依同一套規則檢查；封存之後，`authorize`、supervisor 與 fixture 序列都在執行範圍內比對計畫，不再從案例欄位推算。模型寫的步驟受最嚴的規則約束：header 只能用固定詞彙裡操作者為該端點列出的值、身分只能是可選的，在 live run 裡，本文或寫入只送往操作者標記 `model_body` 的端點；POST 只有操作者自己的案例能宣告沒有副作用。supervisor 是目標前最後一個受信任的節點，送出前照樣以計畫重驗。

每個階段向模型要的都是一次模型回答，由 `answers.py` 的 `ModelAnswers` 處理：送出前預扣以 token 估算的保留額度，經「送出一次」的 port 送出（每次呼叫等待的時間不超過 profile 的逾時，也不超過 run 時間預算的剩餘時間，至少 1 秒；時間用完時還在進行的呼叫以逾時結束，用量不明），在本機驗證，不合格時再問一次（重試前，第一次呼叫的保留額度先換成它的實際用量，不會兩份疊加；回覆完全沒有內容時不加重試提示、原樣再問，每次都空就以 `empty_response` 結束）；每位 Agent 作答結束時結清它的用量與保留額度。成功或已計量的失敗就釋放保留額度；取消時，進行中那次呼叫以位元組計的上限計為已用，之前的呼叫以實際用量計；每次呼叫計量後，run 的已用加上保留額度超過預算就停止；用量不明時只保留那次呼叫的保留額度（扣掉它回報的部分），之前已計量的呼叫計為已用、不再保留，並停止之後的付費呼叫，控制器重啟時也看得到，呼叫若既沒帶回有計量的回覆、也不是 ProviderError，同樣算用量不明；保留額度還沒存好就被取消時，呼叫沒有送出，呼叫次數與保留額度當場退回。每次重試在活動紀錄留一筆 warning，只記 Agent、階段、第幾次與驗證位置；位置只用 schema 宣告過的欄位名稱，模型寫的文字不會進紀錄。各階段不自己計量，也不自己歸零保留額度。

階段經 `stage_answers.py` 的 `StageAnswers` 取得模型回答，它決定角色由誰回答、答案留不留：沒有專責 Agent 的角色由 commander 回答，可選的 reporter 沒有設定就跳過；答案只在依賴它的檢查都通過後才保留，續跑時問同一個問題就沿用、不再付費，並重跑檢查；沒通過就移除，下次重問。代答跟著實際作答的 Agent 走：commander 代替別的角色作答時，由列了 commander 的備援代答。三位審查員各自作答、不保留，續跑以已封存的審查為準。

## 限制

沒有完整的語意呼叫圖或窮盡的原始碼閱讀、沒有經證明的模型獨立性、不能以合成基準宣稱有效性、沒有遠端 fleet／SaaS、沒有任意的瀏覽器自動化、沒有正式環境的部署／修補。透過操作者提供的標頭進行的原始碼對部署比對，只證明該標頭相等，而非與原始碼的密碼學對應。主機管理員仍然受信任；檔案雜湊不是鑑識等級的不可變性。

---
# Architecture and methodology — 0.2.3

## Control and data planes

```mermaid
flowchart TB
  subgraph CP["Trusted control plane"]
    direction TB
    UI["React console<br/>frontend/src"]
    API["FastAPI: session / CSRF / scope<br/>api.py · workspace_api.py"]
    F["Progress feed<br/>progress.py"]
    C["Commander and LangGraph stages<br/>service.py · workflow.py"]
    MG["Model gateway · per-agent profiles<br/>stage_answers.py · answers.py · providers.py"]
    G["Deterministic gates<br/>policy.py · contracts.py · domain.py"]
    SUP["Independent supervisor + persistent lease<br/>worker_runtime.py · lease.py<br/>holds target credentials · IP-pinned transport target_transport.py"]
    EC["Independent effect collector<br/>effect_collector.py"]
    R["Report summary and export<br/>api.py · reporting.py"]
    DB[("Evidence writer and job ledger<br/>store.py · traceability.py")]
  end
  subgraph UT["Untrusted data and execution"]
    direction TB
    REPO["Repository under test"]
    ST["Raw private staging<br/>staging.py"]
    SN["Redacted snapshot<br/>snapshot.py"]
    LLM["Model endpoints"]
    SC["Read-only whitebox scanner worker<br/>worker_runtime.py · deploy/scanners"]
    BW["Docker blackbox worker (network none)<br/>worker_entry.py · tool_runners.py"]
    T["Approved staging target<br/>or fixtures/ synthetic targets"]
  end
  UI -->|"Open session: startup token; other API calls: cookie + CSRF"| API
  DB -.->|"per-run wake after commit"| F
  C -.->|"wake on attempt end"| F
  F -->|"read summary, then events after cursor"| DB
  F -->|"events and end status"| API
  API -.->|"SSE; console refetches on progress"| UI
  API --> C
  REPO --> ST
  ST -->|"snapshot_source"| SN
  C -->|"run_scanner"| SC
  ST -->|"Gitleaks · path"| SC
  ST -->|"Semgrep / OSV · public_path"| SC
  C -->|"resource_manifest.py"| V["Pinned images, rules and OSV data"]
  V --> SC
  C --> MG
  SN -->|"the only source models see"| MG
  MG <--> LLM
  MG -->|"model output"| G
  SC -->|"scanner artifacts"| G
  C --> G
  G -->|"Sealed cases"| C
  C -->|"Operator approval for live model cases"| SUP
  SUP <-->|"Unix socket relay"| BW
  SUP -->|"exact METHOD/path · identity · IP · budget"| T
  T -.->|"side effects (fixture path)"| EC
  EC -.->|"event sequence and sink receipts"| SUP
  C --> DB
  SUP -->|"observations"| C
  API --> R
  DB -->|"Unchecked details, verified on export"| R
  R --> API
```

### Module map

Each node above maps to code in `backend/vibe_audit/` (or the named directory). The two boxes are the trust boundary described below: anything from the untrusted box reaches the control plane only as data, through a gate or the supervisor. The README's "Architecture Overview" draws the same system by stage. The table's last row holds the supporting modules that have no node in the diagram.

| Node | Implementation |
|---|---|
| React console | `frontend/src` (built into `frontend/dist`, served by FastAPI) |
| FastAPI: session / CSRF / scope | `api.py`, `workspace_api.py`, `calibration_api.py` (the console's calibration rounds); `api.py` handles the session and SSE framing for `GET /api/runs/{id}/events` |
| Progress feed | `progress.py` subscribes to notifications, reads events and determines when to finish |
| Commander and LangGraph stages | `service.py` dispatches, `workflow.py` builds the graph from `STAGES`, `interruption.py` reconciles lost attempts and retries unsaved final states, `closeout.py` for final persistence and retest write-back |
| Attempt outcomes, cancellation and cleanup | `lifecycle.py` |
| Preflight checks and source snapshots | `preflight.py` |
| Scanning and independent review | `whitebox.py` |
| Claim merging and adjudication | `adjudication.py` |
| Threat modeling and freezing | `threat_model.py` |
| Case design and sealing | `case_design.py` |
| Approval checks, dispatch and journaling | `blackbox.py` |
| Evidence integrity and report attribution | `report_stage.py` |
| Model gateway · per-agent profiles | `stage_answers.py` (`StageAnswers`: who answers a role, an answer kept only once it passes the stage's checks and reused on resume), `answers.py` (`ModelAnswers`: reservation, metering, validation and the bounded retry, the operator's fallback), `providers.py` (`LiteLLMPort`: one send through LiteLLM, no implicit fallback) |
| Deterministic gates | `policy.py` (manifest, whitebox, threat and case gates and `authorize`), `contracts.py`, `domain.py`; the request rules (headers, path, identity, run scope, source and the request plan) in `request_rules.py`, and after sealing `authorize`, the supervisor and the fixture sequence all match the case's request plan; the standards ID catalog in `catalog.py`, the JSON schemas of catalog and benchmark files in `schemas.py` |
| Independent supervisor + persistent lease | `worker_runtime.py`, `lease.py`; standard-library-only numeric-IP-pinned single-hop transport and unified credential redaction in `target_transport.py`; origin and credential bindings, request preparation, case execution and oracles in `adapters.py` |
| Independent effect collector | `effect_collector.py`, used through `fixture_protocol.py` |
| Evidence writer and job ledger | `store.py`, `traceability.py`; `api.py` rechecks evidence on export and returns 409 on failure. `reporting.py` separates workflow, coverage and evidence integrity |
| Raw private staging / redacted snapshot | `staging.py` builds a full copy for Gitleaks and a second copy excluding secret files for Semgrep and OSV. `snapshot.py` redacts the full copy for models |
| Read-only whitebox scanner worker | `sandbox.py`, `run_scanner` in `worker_runtime.py`, `deploy/scanners/`; scanner inputs and provisioning resources pinned in `resource_manifest.py` |
| Docker blackbox worker | `container_worker.py`, `worker_entry.py`, `tool_runners.py`, `fixture_steps.py`, `deploy/worker/` |
| Approved staging target | Supplied by the operator; synthetic targets in `fixtures/` |
| Supporting modules outside the diagram | `settings.py` (the backend process's VIBEAUDIT_* settings), `messages.py` (Chinese wording of the fixed English messages), `diagnostics.py` (failure reasons kept only on this machine), `benchmark.py` (the budget-matched benchmark), `benchmark_matching.py` (blind-review matching of benchmark findings) |

The trusted control plane includes operator configuration, the model gateway, supervisor, database and evidence writer. Repository, model, target, scanner artifacts and report text are untrusted data. JSON schema validation does not establish semantic correctness. The broker is the enforcement point; model prompts are not security boundaries.

The API listens on 127.0.0.1 only. A browser gets a session by sending the startup token, printed as the `#token=…` fragment of the launch URL or fixed with `VIBEAUDIT_SESSION_TOKEN`, to `/api/session` in `X-VibeAudit-Token`. It then holds an 8-hour HttpOnly, SameSite=Strict cookie, and every other `/api` request, reads included, must also carry `X-CSRF-Token`. Cookies are not isolated by port, so a staging service the operator opens in the same browser receives the cookie; the CSRF token lives only in the workbench tab's port-scoped sessionStorage, and `/api/session` never returns it to a cookie-only caller. The event stream and report exports are fetched with that header rather than through EventSource or plain links. Every request must carry an allowed Host, and an allowed Origin when it sends one.

## Ordered methodology

`Engine` supplies each stage with the storage, policies and callbacks it uses. Seven `execute` functions exchange state through the run record. Stages cannot import each other, `service` or `api`. Architecture tests include lazy imports inside functions and reject cycles within the package. Finalizing a job and advancing the run version share one transaction. The job ID, run ID, case ID and open status must all match.

1. Freeze source staging, redacted context, deployment declaration, scope, budgets, profiles and resource versions. Record omissions.
2. Probe exact model endpoints. Each of three independent reviewers receives identical core questions and source context. The commander's focus, written after reading the file names, goes to two of them only; the reviewer the operator lists last in the manifest reads none of it, so at least one review is not steered by the commander. Static scanners can run concurrently; initial reviewers cannot see their conclusions.
3. Seal all reviews, retain the union, preserve individual claims, inspect exact source references and run at most one challenger round. Votes cannot establish or dismiss a finding; nor can a challenge, which only goes with the finding it questions to the threat_modeler, so a questioned finding is turned into a threat a case can test and the execution settles it.
4. Establish assets, actors, trust boundaries, dataflows, threats and security requirements. Model-derived requirements retain derived provenance. Existing controls need evidence; unknowns remain visible.
5. Validate threat completeness and canonical standard IDs. Compile only traceable, scoped cases with positive controls, explicit oracle, allowed identities and cleanup. A model-designed case may use only test identities the operator marked model_selectable, and its header values are single values from fixed vocabularies with no lists or q parameters, limited further to the values the operator lists for that method and path in allowed_requests[].model_headers (none by default), and each header name has one spelling and a fixed order, so it cannot pick a privileged account or carry snapshot text to the target beyond a few bits of choice. Its cleanup comes from the engine, never from the model. In a live run, model-designed cases wait for the operator to approve the sealed set (a receipt over the case hashes) before black-box execution starts, and a model-written body goes only to an allowed request the operator marked model_body. A model-designed deny_sensitive oracle may allow only 401, 403 and 404, so a leak served with 200 never reads as a pass; the approval can confirm model-designed oracles case by case, and in a retest only a pass of a confirmed oracle turns a finding resolved_in_retest.
6. Execute externally through a source-free worker. Every request checks capability, lease, run/case binding, method/path, identity, IP and budget. Deployment header mismatch stops the branch. Target IPs are never cloud metadata, link-local, unspecified or multicast addresses; preflight refuses a target that is this console or its database, a test identity whose credential is also a model key, and one whose credential VIBEAUDIT_TARGET_CREDENTIAL_ORIGINS does not bind to the target's origin (the supervisor checks that binding again before sending). An http_case task sends its positive controls and then its case once, in the order the supervisor fixes, and the black-box worker receives only the case fields it needs to send and judge it.
7. Evaluate actual observations. Distinguish pass/fail, inconclusive, blocked, execution_error and outcome_unknown. Preserve evidence and counter-evidence; export only run-owned verified artifacts.
8. A fix creates a new linked run with new source/deployment identification. Unknown side effects require reconciliation/reset rather than replay.

Standards classify threats and requirements; they do not create compliance automatically. The bundled registry contains ASVS 5.0.0, WSTG 4.2, LLM 2026 and Agentic 2026 canonical entries with source pins and quality notes. WSTG's duplicated source identifier retains both subitems in one canonical entry.

## Isolation and recovery

Concurrent issuers compete on the unique task idempotency key. The winning task and lease commit together. Losing connections receive no lease. Revoking a lost worker's lease after dispatch marks outstanding results `outcome_unknown` and prevents automatic replay.

`fixture_protocol.py` handles setup and cleanup and calls `tool_runners.py`. Both use `fixture_steps.py` to validate sealed requests and collect observations. The controller denies a pending grant on cancellation or revocation. Sent requests with missing results remain unknown and cannot be replayed by resuming.

The console uses `useRunProgress.ts` for event streaming and polling. An event exceeding 65,536 UTF-16 code units closes the stream and leaves polling active. Events during a read trigger one follow-up read. Each read has a 15-second timeout and failures back off to 30 seconds. Switching runs or ending the session cancels the subscription and pending read.

Linux Docker workers use nonroot UID 65532 for whitebox and 65533 for blackbox, dropped capabilities, read-only filesystems, resource/output limits and network none. The runtime refuses a Docker daemon that applies no seccomp profile, and records which daemon security options (AppArmor, user namespaces, rootless) were active; a kernel vulnerability can still break out of a container. Only whitebox receives the immutable source staging mount; staging makes two copies, and only gitleaks mounts the one holding the secret files, while semgrep and OSV mount the one without them (secret files are told apart as the model snapshot tells them), since a subverted scanner can only carry out what it can read. Tool output goes to a size-bounded in-container tmpfs, not a host directory. The private staging copy (which keeps the repository's secret files for the scanners) is deleted when the whitebox stage completes and whenever an attempt ends, blocked, failed or cancelled; at startup any copy left on disk is removed. A resumed scan restages the source and must match the frozen intake exactly, or the run stops. Directories the intake skips (build output, dependencies, .git, links) are recorded as omissions, because neither scanners nor models see them; a build-output directory skipped by name (build, dist, .next) that holds a file the snapshot would read is a gap instead, since the repository under test could hide code there (the search is bounded, and one it cannot finish or read is a gap too). Each worker's host work directory is deleted after confirmed cleanup; while cleanup is unconfirmed the directory stays for the operator, and once the supervisor has exited the controller redacts the supervisor record left in it with every credential of the run (the supervisor never holds the model keys, so only the controller can remove one a target echoed). Neither worker gets the Docker socket or target credentials. The privileged operator provisions images and offline data separately; scans never pull images or install dependencies.

The independent Python supervisor uses a Unix socket relay and owns target credentials, IP-pinned transport and dispatch ledger. It survives controller loss long enough to revoke communication and terminate the worker. Lease expiry, cancellation or controller EOF revoke sockets before process/container cleanup. It does not claim to undo an already completed remote side effect.

PostgreSQL stores job and lease records; the graph uses no checkpointer and writes no LangGraph checkpoint. Resume restarts against the stored run record, not from graph state. It is refused while a job is still sent, a worker awaits cleanup or an execution is outcome_unknown. Otherwise the graph restarts against the stored run record: manifest policy is checked again, stages already marked complete are skipped, an interrupted whitebox stage reuses sealed reviews whose input hash still matches the source digest, and blackbox re-runs the case gate on the stored cases before dispatching only case repetitions that have no execution yet. Jobs become sent before I/O; aggregate result and completed job are committed atomically. A crash may leave harmless orphan artifacts but cannot promote an uncertain dispatch into a fresh implicit attempt: on restart, or when an attempt stops before recording a result, every job still marked sent becomes an outcome_unknown execution with a gap, so exports show it and resume refuses the run. One process controls a data directory and a database: before its startup recovery the engine locks the data directory (`controller.lock`) and, with PostgreSQL, takes a session-level advisory lock on a connection of its own; a second process waits 10 seconds and then refuses to start, so it neither marks the first one's running runs incomplete nor deletes its staging. A database restart, an idle timeout or a proxy can end the advisory lock's session unseen, so the lock is confirmed again before every write of a run or job and on every reconnect; once another process holds it, `ControllerBusy` is raised and this process writes nothing more. The event loop does no database work: each save of an attempt is serialized into a snapshot on the loop and written by a thread, and saves of one run take turns, so an earlier snapshot never overwrites a later one; when the API creates, reads, starts, cancels, resumes or approves a run, settling an interrupted run, the checks and the save run in a thread, and only registering an attempt and changing a live attempt's in-memory copy happen on the loop. A progress stream reads on subscription. A store commit or an ended engine attempt wakes that run’s followers in the same process. Each follower reads the summary and then events after its cursor in a thread, with a 15-second idle heartbeat for catch-up. The console opens the stream for the selected running or cancelling run, refetches on progress and retains a 2.5-second poll with backoff up to 30 seconds on errors. An attempt's last save is retried for a few seconds; the closing event is not saved on its own but with the closing settle and the last save, so against an unreachable database a thread, not the event loop, waits out the connect timeout; when the database is still unreachable the final state stays in memory and the next resume, cancel, approval, reconcile or a normal shutdown saves it first, after recording the sent jobs its closing could not settle as outcome_unknown; at run time the advisory lock is confirmed with a single try, and if another process took it the action is refused with 409; and a run the store calls running that no attempt holds is closed as a restart would close it (incomplete). The supervisor separates three cases: a request that never left (connection or address failure) has no effect; a read-only request whose answer cannot be relayed (redirect, compression, size, non-UTF-8, a truncated body) is a known observation that ends only its case; a state-changing request in any of those situations stays outcome_unknown. A HEAD answer has no body whatever its Content-Length. A missing or changed deployment header stops the run, and resume refuses it. Execution and cleanup have separate fixed lifecycle identities, both replay-protected. SQLite and process_test are for explicitly synthetic/test paths, not production isolation.

## Tool and AI boundaries

ZAP executes only the reviewed requestor/passive plan. Schemathesis uses an explicit schema example. Playwright uses its API client. promptfoo uses local custom provider/eval assertions; PyRIT uses a controlled target. Tools do not independently expand targets or generate arbitrary programs. Their artifacts are auxiliary: security oracles rely on supervisor observations and independent receipts.

Built-in TS Web and Python AI targets are synthetic and deterministic. AI trials reset session/fixtures five times. Collector events distinguish proposed → denied/allowed → invoked → committed; a mock sink receipt proves only the synthetic sink effect. Generic target profiles require operator-declared lifecycle steps and a separately registered trusted collector binding. Text returned by the target cannot register a binding or forge trusted provenance.

Every request to the target is judged by the request rules in `request_rules.py`. A case is sealed with its request plan: its own request, its positive controls and the fixture lifecycle the engine adds, each step with its method, path, identity, headers, body and source (the model, the operator or the engine). Sealing builds the plan by the same rules the case gate checks; after sealing, `authorize`, the supervisor and the fixture sequence match the plan within the run scope rather than working it out from the case's fields. A step the model wrote is held to the strictest rules: only header values the operator lists for that endpoint from the fixed vocabulary, only selectable identities, and in a live run a body or a write only to an endpoint the operator marked `model_body`; only an operator's own case may declare a POST free of side effects. The supervisor, the last trusted hop before the target, checks against the plan again before sending.

What every stage asks a model for is one model answer, handled by `ModelAnswers` in `answers.py`: it holds a reservation estimated in tokens before sending, sends through a send-once port (no call waits longer than the profile's timeout or than the run's time budget has left, with a floor of 1 second; a call still running when the time is spent ends as a timeout, with unknown usage), validates locally, asks again once if the answer is invalid (before the retry the first call's reservation gives way to its actual usage, so two are never stacked; a reply with no content at all is asked again unchanged, with no retry hint, and empty every time ends as `empty_response`), and settles each Agent's usage and reservation when its attempt ends. A success or a metered failure releases the reservation; a cancellation charges the call in flight at its byte bound as used, and the calls before it at their actual usage; once a call is metered, a run whose usage and reservations pass the budget stops the answer; unknown usage keeps only that call's reservation, less any part it reports, counts the metered calls before it as used rather than held, and stops further paid calls, which a controller restart also sees, and a call that ends in neither a metered reply nor a ProviderError counts as unknown usage too; a reservation cancelled before it is saved was never sent on, so its call count and reservation are given back at once. Each retry leaves one warning in the activity log naming only the Agent, stage, attempt and validation site; the site names only fields the schema declares, so nothing the model wrote reaches the record. No stage meters usage or clears the reservation itself.

Stages get their model answers through `StageAnswers` in `stage_answers.py`, which decides who answers a role and whether the answer is kept: a role with no dedicated Agent is answered by the commander, and the optional reporter, if none is configured, is skipped; an answer is kept only once every check that depends on it passes, and a resumed stage asking the same question reuses it unpaid and checks it again; one that fails is removed and asked again next time. A fallback answer follows the Agent that actually answers: when the commander answers in another role's place, the fallback that lists the commander answers. The three reviewers each answer on their own and keep nothing; a resume goes by the sealed reviews.

## Limits

No complete semantic call graph or exhaustive source reading, no proven model independence, no effectiveness claim from synthetic benchmarks, no remote fleet/SaaS, no arbitrary browser automation, no production deployment/patching. Source-to-deployment matching via an operator-supplied header proves that header equality, not cryptographic correspondence to the source. Host administrators remain trusted; file hashes are not forensic immutability.
