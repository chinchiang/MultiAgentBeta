# Vibe Audit 0.2.3

**安全提醒**　僅使用 [v0.2.3 發行頁](https://github.com/chinchiang/MultiAgentBeta/releases/tag/v0.2.3) 公開的 `vibe-audit-0.2.3.zip`。若尚未公開，請等待獨立核准與正式發布。驗證建置來源證明和雜湊後再解壓。舊版缺少後續安全修正。

Multi-Agent 資安測試工具包：**白箱獨立審查 → 威脅建模 → 案例與 Oracle → 隔離黑箱 → 證據裁決**。

AI Commander 負責派工；程式 Harness 強制範圍、階段、權限、預算與證據。三個 reviewer 可分別指定 Claude、OpenAI、Nemotron 或本地端點；沒有靜默 fallback：只有操作者明確設定的備援模型，會在指定 Agent 拒答、輸出被截斷或每次都沒有回答時代答，並記在報告裡（Gemini 3.8 Flash 會間歇回傳空回答，run13（2026-12-27）的 25 次嘗試有 12 次，用它當審查員時建議設定備援，見 #246）；也不用多數票決定漏洞。

每個模型 profile 的 `max_output_tokens` 預設 3000，一般模型夠用。推理模型（例如 GLM、Gemini 3.8 Flash）隱藏的推理也算在這個上限裡，用 3000 可能被截斷，建議明寫 8000 以上：依 #260 由真模型校準估計，GLM 在 test-notes 樣本的輸出約 4,500～8,950 tokens（記帳扣掉約 850 的輸入）。每次嘗試送出前都會先保留「輸入＋輸出上限＋餘裕」的保留額度，白箱的三位審查員又是同時送出，保留額度會疊加，所以調高輸出上限時，run 的 `budget.max_tokens` 也要跟著調高。

[發布驗收與公告清單](docs/RELEASE_ACCEPTANCE.md)記錄發行驗收結果及持續追蹤項目。

**已以真模型跑過 28 次 run（2026-10-10～11-03），其中 14 次到達 `stage=complete`，這 14 次均為 `status=incomplete`，其餘停在中途後修正；用量至少約 422 萬 tokens（沒有完整回報）。對象只有本 repo 的合成靶場，用來驗收流程，不是評估效果；沒有付費效果實驗，不宣稱減偏、檢出率或成本改善。** 用過的模型是 Claude Opus 5.5 與 Sonnet 5.5（Bedrock）、Gemini 3.8 Flash（經 OpenAI 相容端點）、Gemma 4，以及在本地 LM Studio 上的 Nemotron 3 Super 與 Qwen；OpenAI 自家的 API（api.openai.com）與 NVIDIA NIM 還沒有以真模型驗收。每次 run 的設定與結果、真實工具與隔離基礎設施的驗收，都列在 [驗證紀錄](docs/VALIDATION.md)；本地測試使用明確標示的合成模型/靶場。

## 開啟控制台

Windows 需 Python 3.12+ 與 Node 24。第一次安裝會下載固定版本的相依套件：

```powershell
powershell -ExecutionPolicy Bypass -File scripts/setup.ps1
powershell -ExecutionPolicy Bypass -File scripts/start-local.ps1
```

工具需在原始碼目錄執行：catalogs、fixtures 與 UI 建置不在 Python 套件內。要用 `vibe-audit` 指令請在此目錄 `pip install -e .`；複製出去的 wheel 會拒絕啟動。

開啟啟動時終端機印出的網址（`http://127.0.0.1:8000/#token=…`），先選「合成示範」。權杖只用來建立 session，同一分頁重新整理不需再帶，新分頁請重新開啟啟動網址；後端重啟會產生新權杖，可用 `VIBEAUDIT_SESSION_TOKEN`（32–256 個 URL-safe 字元）固定。控制台可保存專案/模型設定、檢視三份審查、威脅/需求/案例追溯、證據與用量，匯出 JSON/Markdown/SARIF，建立保留原始關聯的修補複測。右上角的「English／中文」按鈕可切換介面語言，選擇會記在這個瀏覽器。

Windows 原生不執行 live 隔離掃描。真實工作流請在 Linux 或 WSL2 依 [Linux 操作指南](docs/LINUX_SETUP.md) 啟動，使用 PostgreSQL、Docker、已準備的模型端點與使用者提供的隔離 staging。

## 能力與邊界

| 層次 | 交付 |
|---|---|
| 指揮核心 | FastAPI + LangGraph、PostgreSQL job ledger、獨立 supervisor/lease、恢復與停止（恢復依已存的 run 紀錄重新檢查閘門，跳過已完成的階段與執行；圖不使用 checkpointer） |
| 白箱 | 同範圍三模型隔離初審、證據聯集、一輪 Challenger、來源引用驗證、Semgrep/Gitleaks/OSV |
| 威脅模型 | 自有 JSON、資產/資料流/信任邊界/Requirement、版本與來源、462 個 canonical 標準 IDs |
| Web 黑箱 | 受控 HTTP、ZAP requestor/passive、Schemathesis explicit examples、Playwright API、登入/登出 fixture |
| AI 黑箱 | promptfoo 本地 eval、PyRIT target、reset/cleanup protocol、五次試驗、獨立工具事件與 sink 收據 |
| 結果 | 證據雜湊/歸屬驗證、狀態分級、缺口、追溯工作台、關聯複測、三種匯出 |
| 比較評估 | 七組公平預算 runner、合成 plumbing 與本地 AST 基線、人工 ground-truth 格式；沒有真模型效果結論 |

工具整合使用有界、固定案例。此版沒有任意站點探索、全站主動 fuzz、任意瀏覽器腳本、任意 shell、自動修補/部署、多人 SaaS 或法證級不可竄改儲存。查看 [完整交付對照](docs/DELIVERY.md)。

## 系統架構與流程 (Architecture Overview)

下圖依程式實際行為繪製。操作者透過本機控制台呼叫 FastAPI；下圖呈現 live 模式的主要路徑。示範模式使用合成審查與程序內的 fixture，略過外部掃描。評估在 `workflow.py` 的 LangGraph 圖中依序走過七個階段，每個階段結束時由程式閘門判定能否繼續。各階段經 `stage_answers.py` 決定角色由誰回答、答案留不留，模型回答只經 `answers.py` 取得，由它經 `providers.py` 送出；黑箱請求只能經獨立 supervisor 送往目標；run、job、lease 與證據都寫入 `store.py`。實線是控制與資料流程，虛線是模型呼叫、事件回報與副作用觀測。控制／資料平面與信任邊界見 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)，API 與模組契約見 [IMPLEMENTATION.md](IMPLEMENTATION.md)。

```mermaid
flowchart TB
  OP(["操作者瀏覽器"])
  UI["React 控制台<br/>frontend/src・中英切換 i18n.ts"]
  API["FastAPI<br/>api.py・workspace_api.py<br/>session／CSRF／Host-Origin 檢查"]
  OP --> UI
  UI -->|"建立 session：啟動權杖；其餘 API：cookie ＋ CSRF"| API
  API -.->|"SSE 進度事件"| UI

  subgraph ENG["LangGraph（workflow.py）"]
    direction TB
    S0["① intake／preflight<br/>policy・staging・snapshot<br/>模型探測・標準目錄版本"]
    S1["② whitebox<br/>3 位 reviewer 各自審脫敏快照<br/>審查期間依序執行選定的掃描器"]
    S2["③ adjudication<br/>證據聯集・引用核對<br/>至多 1 輪 challenger"]
    S3["④ threat_model<br/>資產・信任邊界・威脅・Requirement<br/>policy.threat_gate 比對標準 ID"]
    S4["⑤ case_design<br/>contracts・fixture_protocol<br/>policy.case_gate"]
    Q{"live 且有<br/>模型設計案例？"}
    S6["⑥ blackbox<br/>policy.authorize・worker_runtime"]
    S7["⑦ report<br/>驗證證據雜湊・選用 reporter 只能在同一嚴重程度內排序"]
    S0 --> S1 --> S2 --> S3 --> S4 --> Q
    Q -->|"否"| S6
    S6 --> S7
  end

  API -->|"建立 run"| DB
  API -->|"啟動或恢復，重新進入階段圖"| S0
  API -->|"取消 run"| ENG
  Q -->|"是：停在「待核准案例」"| AP["操作者在工作台核對並核准<br/>POST /api/runs/{id}/approve-cases"]
  AP --> S6

  LLM["模型端點<br/>answers.py → providers.py（LiteLLM，無隱性 fallback）"]
  S0 & S1 & S2 & S3 & S4 & S7 -.-> LLM

  SCAN["隔離掃描 worker<br/>worker_runtime.py・run_scanner<br/>Semgrep／Gitleaks／OSV"]
  S1 --> SCAN
  SCAN -->|"sandbox.py"| S2

  subgraph BOX["黑箱執行區"]
    direction TB
    SUP["controller ＋ 獨立 supervisor<br/>worker_runtime.py・lease.py"]
    WK["Docker worker（network none）<br/>worker_entry.py・tool_runners.py"]
    SUP <-->|"Unix socket relay"| WK
  end
  S6 --> SUP
  TGT["目標 staging<br/>或 fixtures/web-api・ai-agent"]
  SUP -->|"精確 METHOD/path・身分・IP・預算"| TGT
  TGT -.->|"副作用（fixture 路徑）"| EC["effect_collector.py<br/>事件序列與 sink 收據"]
  EC -.-> SUP

  DB[("store.py ＋ traceability.py<br/>run・job・lease・證據<br/>PostgreSQL（正式）／SQLite（示範）")]
  ENG <--> DB
  API <-->|"讀取 run・證據<br/>匯出 JSON／Markdown／SARIF"| DB
```

| 階段 | 主要模組 | 做什麼、靠什麼把關 |
|---|---|---|
| ① intake／preflight | `preflight.py`、`api.py`、`policy.py`、`staging.py`、`snapshot.py`、`answers.py`、`catalog.py` | 建立不可變 manifest；複製 raw 私密 staging 並產生脫敏快照；探測模型端點；記錄標準目錄版本；檢查憑證綁定與目標 IP |
| ② whitebox | `whitebox.py`、`stage_answers.py`、`answers.py`、`snapshot.py`、`sandbox.py`、`worker_runtime.py` | 3 位 reviewer 並行審同一份脫敏快照並各自封存；審查期間由隔離 worker 依序執行選定的掃描器。只有 Gitleaks 讀完整副本，Semgrep 和 OSV 讀排除機密檔的副本；`policy.whitebox_gate` |
| ③ adjudication | `adjudication.py`、`stage_answers.py`、`answers.py` | 保留所有主張的聯集、核對原始碼引用、至多 1 輪 challenger；不以多數票決定 |
| ④ threat_model | `threat_model.py`、`stage_answers.py`、`answers.py`、`policy.py`、`catalog.py` | 建立資產、信任邊界、資料流、威脅與 Requirement；`policy.threat_gate` 比對標準 ID 與版本 |
| ⑤ case_design | `case_design.py`、`stage_answers.py`、`answers.py`、`contracts.py`、`request_rules.py`、`fixture_protocol.py`、`policy.py` | 操作者自填或模型設計的固定案例；header 名稱正規化；封存時寫入請求計畫（每一步的方法、路徑、身分、header、本文與來源）；`policy.case_gate` 檢查追溯、oracle、執行範圍與身分 |
| 核准 | `api.py`（approve-cases） | live 且有模型設計案例時停在「待核准案例」；操作者核准這組封存案例後才送出第一個請求 |
| ⑥ blackbox | `blackbox.py`、`policy.py`、`request_rules.py`、`worker_runtime.py`、`lease.py`、`worker_entry.py`、`target_transport.py`、`tool_runners.py`、`adapters.py`、`fixture_protocol.py`、`effect_collector.py` | 每個請求都要是案例請求計畫裡的一步，並經 supervisor 檢查 lease、方法／路徑、身分、IP 與預算才送往目標；結果分為 pass／fail／inconclusive／blocked／execution_error／outcome_unknown |
| ⑦ report | `report_stage.py`、`reporting.py`、`stage_answers.py`、`answers.py`、`store.py`、`traceability.py` | 驗證證據雜湊；選用 reporter 只能在同一個嚴重程度內重新排序既有發現；`api.py` 匯出時重新驗證證據，附上 `report_summary`。`reporting.py` 產生摘要、Markdown 與 SARIF |

### 整體目錄結構

```text
MultiAgentBeta/
├── backend/vibe_audit/            # Python 套件（pip install -e . 後提供 vibe-audit 指令）
│   ├── __main__.py                #   啟動 uvicorn（只聽 127.0.0.1）並印出含權杖的網址
│   ├── api.py                     #   FastAPI：session／CSRF／Host-Origin、runs、approve-cases、SSE、證據、報告、靜態介面
│   ├── workspace_api.py           #   專案、模型範本、標準目錄、追溯、複測、裁決、清理確認
│   ├── calibration_api.py         #   控制台的校準輪次：資料集、建立、開跑前試探、背景執行、取消、SSE 進度、匯出、刪除與重啟收尾（#284）
│   ├── service.py                 #   執行協調與階段派工
│   ├── lifecycle.py               #   執行結果、取消與結案清理
│   ├── preflight.py               #   執行前檢查與快照
│   ├── whitebox.py                #   掃描與獨立審查
│   ├── adjudication.py            #   主張合併與審議
│   ├── threat_model.py            #   威脅建模與凍結
│   ├── case_design.py             #   案例設計與封存
│   ├── blackbox.py                #   核准檢查、派送與工作日誌
│   ├── report_stage.py            #   證據完整性與報告歸屬
│   ├── workflow.py                #   LangGraph 階段順序與續跑
│   ├── interruption.py            #   中斷後的請求與工作結算
│   ├── closeout.py                #   最終存檔與複測回寫
│   ├── reporting.py               #   Markdown（中／英）與 SARIF 2.1.0 報告渲染與跳脫
│   ├── answers.py                 #   一次付費的模型回答：保留額度、計量、驗證與重試、備援代答、模型探測
│   ├── stage_answers.py           #   階段答案：每個角色由誰回答，答案通過階段檢查才保留、續跑沿用
│   ├── providers.py               #   送出一次的 LiteLLM port、憑證 origin 綁定、無隱性 fallback
│   ├── messages.py                #   錯誤訊息的正體中文對照（API 的 detail_zh、run 的 error_zh）
│   ├── diagnostics.py             #   本機診斷記錄：被固定文字取代的失敗只記例外類型與位置（vibe-audit.log）
│   ├── settings.py                #   後端程序的 VIBEAUDIT_* 設定：一次讀取並檢查（權杖、資料目錄、資料庫、控制台 origins、來源根目錄、目錄與設定檔路徑）
│   ├── staging.py / snapshot.py   #   raw 私密 staging（給掃描器）與脫敏快照（給模型）
│   ├── sandbox.py                 #   白箱掃描器的路徑檢查、上限與結果解析
│   ├── catalog.py                 #   標準 ID 與來源釘選
│   ├── contracts.py / policy.py   #   案例契約；manifest、白箱、威脅、案例閘門與 authorize
│   ├── domain.py / schemas.py     #   資料模型與 JSON schema
│   ├── adapters.py                #   origin 與憑證綁定、請求組裝、有界案例執行與 oracle 評估
│   ├── target_transport.py        #   鎖定數值 IP 的單跳 HTTP(S) 傳輸與統一憑證遮罩
│   ├── request_rules.py           #   請求規則：送往目標的請求能長什麼樣、能不能送出（header、路徑、身分、scope、來源）
│   ├── fixture_protocol.py        #   reset／setup／cleanup 協定、測試身分
│   ├── fixture_steps.py           #   共用的請求序列與觀察結果
│   ├── effect_collector.py        #   獨立事件序列與 sink 收據
│   ├── worker_runtime.py          #   controller ＋ 獨立 supervisor、run_scanner、run_case
│   ├── worker_entry.py            #   主機端 supervisor、Docker API 與 Unix socket broker
│   ├── container_worker.py        #   容器內最小執行進入點與 loopback HTTP relay
│   ├── tool_runners.py            #   黑箱工具固定執行：ZAP／Schemathesis／Playwright／promptfoo／PyRIT
│   ├── lease.py                   #   capability／lease 帳本、續約與撤銷
│   ├── store.py / traceability.py #   PostgreSQL／SQLite 儲存、版本化實體與證據連結
│   ├── progress.py                #   進度串流：commit 與嘗試結束時喚醒，依 seq 交出 run 的事件並判斷何時結束
│   ├── resource_manifest.py       #   掃描器資源版本紀錄
│   ├── benchmark.py / benchmark_matching.py  # 獨立的比較評估工具（不在評估流程中）
│   └── tokenizers/                #   離線 tiktoken 詞彙表與授權
├── frontend/                      # React ＋ TypeScript ＋ Vite 控制台
│   ├── src/                       #   App.tsx（外殼）、run-detail.tsx、create-form.tsx、capabilities.tsx（三個畫面）、ui.tsx（共用元件與標籤）、extensions.tsx、api.ts、types.ts、i18n.ts（中英切換）、messages.ts（引擎訊息中文）、樣式
│   ├── tests/                     #   vitest 單元與元件測試（happy-dom 模擬瀏覽器，不需後端）
│   ├── scripts/                   #   contract-smoke、browser-smoke、check-i18n、check-messages
│   └── dist/                      #   已建置的介面，由 FastAPI 同 origin 提供
├── tests/                         # pytest（45 個檔案，含 test_bilingual_docs.py 文件雙語檢查與 test_properties.py 的 Hypothesis 性質測試）
├── catalogs/                      # ASVS 5.0.0、WSTG 4.2、LLM 2026、Agentic 2026 標準 JSON 與 manifest
│   └── sources/                   #   原始標準內容與授權
├── fixtures/                      # 掃描器規則與設定（Semgrep、Gitleaks、OSV）
│   ├── web-api/                   #   TypeScript Web API 合成靶場（BOLA 案例）
│   └── ai-agent/                  #   Python AI agent 合成靶場
├── deploy/                        # postgres.compose.yml
│   ├── worker/                    #   worker 與工具映像 Dockerfile、鎖定檔、runtime.example.json
│   └── scanners/                  #   Gitleaks、OSV 映像
├── benchmarks/                    # 比較評估設計、synthetic-v1、examples/、results-local/、results-synthetic/
├── docs/                          # ARCHITECTURE、LINUX_SETUP、DOCKER_INTEGRATION_TESTING、VALIDATION、DELIVERY、SOURCES、
│                                  #   VIBESEC_ADVISORIES、threat-model.yaml、run-input.schema.json、驗證收據、截圖、history/、adr/
├── scripts/                       # setup／start-local、dev-env、verify、contract-smoke、provision-runtime／offline-db、package-release、hash-lock、
│                                  #   redact-receipts、summarize-validation、refresh-catalog、render-sample-report、mutation-test、dependency-drift、image-audit、reanchor-doc-refs、check-line-endings、retry-rate-limited、git-hooks/pre-commit（manifest、換行、文件測試與文件行號參照）
├── .github/workflows/ci.yml       # backend（Python 3.12／3.13／3.14：ruff、mypy、pytest ＋ PostgreSQL、契約 smoke）、frontend（typecheck、ESLint、vitest、check:i18n、check:messages、建置一致性、清單）、所有鎖定檔的 OSV 公告（每次 push 與 pull request）、文件行號參照（pull request）與 Windows 全套測試
├── .github/workflows/integration.yml  # 以 deploy/ 建置的映像跑 Docker worker、掃描器、工具、fixture 與完整 pipeline 整合測試
├── .github/workflows/mutation.yml     # mutmut 突變測試：閘門與解析模組的每個突變都要被測試抓到（scripts/mutation-test.py）
├── .github/workflows/mutation-pr.yml  # pull request 只對改動的函式做突變測試（scripts/mutation-test.py --changed）
├── .github/workflows/dependency-drift.yml  # 每週列出落後登錄站的固定版本與 OSV 公告（scripts/dependency-drift.py）
├── .github/workflows/image-audit.yml # 建置相關 PR、每週與發行前核對實際映像 SBOM、套件及公告
├── .github/workflows/release.yml   # v* 標籤觸發 CI、映像及環境檢查，通過後打包、驗證、簽署並建立草稿
├── .claude/                       # SessionStart hook：本機與雲端 session 開始時建好 .venv，core.hooksPath 沒設定時指向 scripts/git-hooks（不進發佈檔）
├── CLAUDE.md                      # 開發指引（不進發佈檔）
├── IMPLEMENTATION.md              # API 與模組契約
├── GLOSSARY.md                    # 專案用語（模型回答、階段答案、保留額度、代答）
├── CODING_STANDARDS.md            # 程式碼審查時的判斷題（工具抓不到的部分）
├── README.md · LICENSE · NOTICE
├── pyproject.toml · requirements.lock.txt · requirements.dev.lock.txt · requirements.mutation.lock.txt · requirements.audit.lock.txt   # 固定版本並檢查雜湊的相依套件：第一份是產品執行期需要的全部，第二份是測試與 lint 工具（跑測試時和第一份一起裝），後兩份只供突變測試與 pip-audit
└── source-manifest.sha256         # 每個被追蹤檔案的雜湊清單（scripts/package-release.py；發行時另產生發行物、工具映像與掃描器執行檔的 CycloneDX SBOM，放進 zip 也放在旁邊）
```

## 安全政策

- 沒有完整三模型初審、有效威脅模型、追溯 Requirement 和 Oracle，黑箱不能取得權限。
- 原始碼只掛載到白箱 worker；黑箱使用不同 UID，無 Docker socket、主機機密或原始碼，容器網路為 none。
- 所有目標請求經獨立 broker；精確 METHOD/path、IP、身分、案例 hash、lease、預算和可選部署 header 每次檢查。redirect 拒絕。HTTPS 目標的憑證以系統 CA 加上該 run 選填的私有 CA（manifest 的 `target_ca_pem`，只收 PEM 的 CA 憑證、上限 64 KiB）驗證；沒有任何受信任 CA 簽署或主機名稱不符時拒絕（`tls_untrusted`）。
- 憑證只能以 VIBEAUDIT_* 環境變數名稱引用，且不能是本工具自己的設定（資料庫 URL、啟動權杖等）或其別名；目標憑證由 supervisor 注入，不交給工具。local_only 僅接受明確 loopback 模型端點。模型金鑰只會送到操作者以 VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS（`名稱=origin`，逗號分隔）綁定的 origin，請求本文無法改變；VIBEAUDIT_OPENAI_API_KEY 與 VIBEAUDIT_ANTHROPIC_API_KEY 預設綁定官方端點。同一個變數或值不能同時當模型金鑰與測試身分憑證；凡是 VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS 綁定（含預設綁定）的模型金鑰，即使本次執行的模型沒用到，也不能當測試身分憑證。測試身分的憑證同樣只送往以 VIBEAUDIT_TARGET_CREDENTIAL_ORIGINS（`名稱=origin`，逗號分隔，同一名稱可列多個 origin）綁定的目標 origin，預設不綁定；live run 用到未綁定的測試身分時預檢即拒絕，supervisor 送出前也再核對一次。
- 模型設計的案例只能使用操作者標記 model_selectable 的測試身分，header 值只能取固定詞彙中的單一值，不得列多項或帶 q 參數（例如 If-Match 只能是 `*`），而且只能用操作者在該端點允許請求行末 JSON 列出的值（API 為 `allowed_requests[].model_headers`，例如 `GET /api {"Accept":["application/json"]}`），沒列的端點不能帶 header；名稱只有一種拼法、依名稱排序送出，大小寫不同的重複名稱會被拒絕；supervisor 送出前再以同一套詞彙重驗。fixture 路徑上模型撰寫的本文只送到操作者在允許的請求行末標 `model-body`（API 為 `"model_body": true`）的端點。live run 有模型設計的案例時，會先停在「待核准案例」，操作者在工作台核對方法、路徑、標頭、本文與身分並核准這組封存案例後，才送出第一個請求。操作者自填的案例不受這些限制。目標 IP 不能是雲端 metadata、link-local、unspecified 或 multicast 位址，預檢也拒絕會連到本控制台或其資料庫的目標。
- 模型用脫敏快照來自私密 staging 副本。每次執行結束與服務啟動時都會嘗試清理副本，失敗會記錄警告；恢復時重新複製並必須與凍結時完全相同。來源讀取有上限，脫敏及路由抽取是啟發式；操作者可以列出確切的合成測試憑證（`unredacted_literals`），完全相同的值才不脫敏、會原樣送給模型，報告在開頭與能力限制的第一條記下未脫敏的數量，與模型金鑰相同時預檢拒絕；略過的目錄（build、dist、node_modules、.git、symlink）與模型寫下的未知事項（包括未知的業務規則）列為能力限制，沒讀到的原始碼檔（超過上限、不是 UTF-8 文字、以原始碼命名的連結）會保留缺口。
- 文字宣稱、HTTP 狀態碼、scanner exit 0、模型共識都不能單獨證明安全。控制或觀測失敗不能判為通過。
- 送出後中斷標示 outcome_unknown，不自動重播。停止先撤銷網路；未確認清理仍顯示未完成。
- loopback 單使用者 session：建立 session 需要啟動權杖（同機其他處理程序無法自行取得 session 再探測模型或讀取證據）。cookie 不分 port，所以建立 session 後的每個 API 請求（含讀取）都另需只存在該分頁 sessionStorage 的 CSRF token；瀏覽器開過的其他本機服務拿到 cookie 也無法使用。另有 Host/Origin 防護，各受保護的 /api 路由也各自檢查 session 與 CSRF，不只靠 middleware。同時最多 8 個 session，閒置 1 小時或滿 8 小時失效，可在工作台登出；session 結束後（無論逾時或登出），控制台會丟掉 CSRF token 與啟動權杖，回到要求開啟啟動網址的畫面；API 可一次結束全部 session，此時自動產生的啟動權杖也會換新並重新印出。錯誤的啟動權杖會讓下一次錯誤回應逐次變慢（上限 5 秒），正確的權杖不受影響。自訂的 VIBEAUDIT_SESSION_TOKEN 必須夠隨機（例如 `python -c "import secrets; print(secrets.token_urlsafe(32))"`），重複字元或重複樣式會被拒絕。資料目錄（VIBEAUDIT_DATA_DIR）在 Linux 上只限擁有者存取（0700），無法設定時服務不啟動；API 與報告以固定文字描述的失敗，其例外類型與程式位置（不含訊息與值）寫在資料目錄的 vibe-audit.log（0600），只留在這台機器；Windows 只執行合成資料的 demo，目錄權限沿用上層目錄的 ACL。受測文字以不可信資料呈現。不要將控制台直接公開到網際網路。

容器、資料庫與控制處理程序的管理者屬信任邊界；本工具無法限制外部 staging 的全部出網，也不能保證找出所有漏洞。

## 文件與開發

- [部署與設定](docs/LINUX_SETUP.md)
- [Docker 整合測試](docs/DOCKER_INTEGRATION_TESTING.md)／[Worker 映像](deploy/worker/README.md)
- [前端建置與連線行為](frontend/README.md)
- [架構與方法](docs/ARCHITECTURE.md)
- [API 與模組契約](IMPLEMENTATION.md)／[用語](GLOSSARY.md)／[程式碼審查規範](CODING_STANDARDS.md)
- [交付對照](docs/DELIVERY.md)／[驗證紀錄](docs/VALIDATION.md)
- [模型減偏比較設計](benchmarks/README.md)
- [來源與授權](docs/SOURCES.md)／[NOTICE](NOTICE)
- [合成範例報告（中英雙語）](docs/sample-report.md)

```powershell
$env:PYTHONPATH = 'backend'
.venv/Scripts/python.exe -m pytest tests -q
cd frontend
npm.cmd run build
```

沒有 Linux/PostgreSQL/固定映像的測試環境，對應整合測試會明確 skip。不能將 skipped 當作驗證通過。

突變測試（Linux，離線）：`python -m pip install --require-hashes -r requirements.mutation.lock.txt` 後執行 `python scripts/mutation-test.py`。mutmut 會逐一改壞 `policy.py`、`adapters.py`、`target_transport.py`、`request_rules.py`、`answers.py`、`stage_answers.py`、`catalog.py`、`lease.py`、`snapshot.py` 與 `messages.py` 的運算子、常數與分支，再跑涵蓋該函式的單元測試（端對端測試套件因執行時間不在其中，仍由 ci.yml 執行）；測試仍通過或沒有測試涵蓋的改動就是盲點，腳本會列出，而任一模組的數量超過 `tests/mutation-baseline.json` 記錄的上限就以非零結束。`tests/test_properties.py` 以 Hypothesis 對純函式（redaction、origin 解析、雜湊、IP 判定、訊息對照、路由擷取、header 檢查）產生輸入驗證性質，同樣離線。lease 測試在 SQLite 與 PostgreSQL 各跑一次（設定 `VIBEAUDIT_TEST_DATABASE_URL` 時；每個測試用自己的資料庫），所以只在 PostgreSQL 上才有差別的鎖定與時鐘改動也抓得到。`.github/workflows/mutation.yml` 每週執行同一件事；pull request 則由 `.github/workflows/mutation-pr.yml` 執行 `python scripts/mutation-test.py --changed origin/main`，只改壞 diff 碰到的函式，每個函式的逃脫數不得超過基準為它記錄的數字（新函式不得有逃脫），只改函式時幾分鐘內就有結果。測試檔改了、刪了或在對照表裡換了模組（`tests/fakes.py` 這類輔助檔算進 import 它的測試檔），`[tool.vibeaudit.mutation.tests]` 列出它所測的模組會整個改壞，以模組上限把關，所以放寬測試也會被抓到；這要跑整個模組，可能要數十分鐘，`tests/test_properties.py` 涵蓋七個模組，接近完整執行。裡面改過的函式仍各自受函式上限把關。比對的基準是分支離開 main 的那個 commit（merge base）。觸發路徑就是這十個模組、`tests/**` 與 `pyproject.toml`（測試選用清單與對照表都在裡面），`tests/test_mutation_gate.py` 檢查它們一致；整模組可能接近完整執行，所以逾時上限與 `mutation.yml` 同為 330 分鐘，手動 dispatch 時以預設分支為比對基準。pull request 的 `mutation-pr.yml` 預設開啟，repository variable `VIBEAUDIT_MUTATION` 設為 `false` 才關閉；每週的 `mutation.yml` 預設關閉，設為 `true` 才自動執行。手動 dispatch 兩者一律執行。相依套件漂移（需要網路）：`python scripts/dependency-drift.py` 讀 `requirements.lock.txt`、`requirements.dev.lock.txt`、`requirements.mutation.lock.txt`、`requirements.audit.lock.txt`、`frontend/package-lock.json`，以及工具映像 `deploy/worker/locks` 的 `python-requirements.txt`、`python-build-requirements.txt` 與 `package-lock.json`，向 PyPI、npm registry 查最新版本、向 OSV 查固定版本的安全公告，印出 Markdown 報告（`--all` 列出全部、`--json` 輸出資料）；未接受的公告、例外失效或查詢不完整會以非零結束。另用 `--inventory` 產生登錄站維護狀態 JSON，含棄用和最近版本超過 730 天的提示，供人工審查。兩者都不會自動升級。`.github/workflows/dependency-drift.yml` 每週把報告寫進 job summary；`--advisories` 只查 OSV、不查最新版本，`ci.yml` 的 advisories job 在每次 push 與 pull request 執行，新公告不必等到每週報告。核心 Apache-2.0；外部工具、規則、模型與標準內容各保留原授權。

---
# Vibe Audit 0.2.3

**Security notice**  Use only the published `vibe-audit-0.2.3.zip` from the [v0.2.3 release](https://github.com/chinchiang/MultiAgentBeta/releases/tag/v0.2.3). If unavailable, wait for independent approval and publication. Verify provenance and hashes before extraction. Older releases lack subsequent security fixes.

Multi-Agent security testing toolkit: **white-box independent review → threat modeling → cases and Oracles → isolated black-box → evidence adjudication**.

The AI Commander dispatches work; the programmatic Harness enforces scope, phases, permissions, budgets, and evidence. The three reviewers can each be pointed at Claude, OpenAI, Nemotron, or a local endpoint; there is no silent fallback: only a fallback model the operator configures answers, when a named agent refuses, is truncated or gives no answer on any attempt, and the report records it (Gemini 3.8 Flash intermittently returns empty replies, 12 of 25 attempts in run13 (2026-12-27), so a Gemini reviewer should have a fallback; see #246); vulnerabilities are not decided by majority vote.

Each model profile's `max_output_tokens` defaults to 3000, enough for most models. A reasoning model's hidden reasoning (GLM or Gemini 3.8 Flash, for instance) counts against that limit, and 3000 can truncate it, so 8000 or more is recommended: #260 estimates from the real-model calibration that GLM's output on the test-notes sample was about 4,500–8,950 tokens (charged tokens less about 850 of input). Every attempt reserves its input, output limit and a margin before it is sent, and the three white-box reviewers send at once, so their reservations add up: when you raise the output limit, raise the run's `budget.max_tokens` with it.

[Release acceptance and advisory register](docs/RELEASE_ACCEPTANCE.md) records release checks and ongoing monitoring.

**There have been 28 runs on real models (2026-10-10 to 11-03), 14 of which reached `stage=complete` with `status=incomplete`; the others stopped part-way and led to fixes. They used at least about 4.22 million tokens (usage was not fully reported). They ran only against this repository's synthetic ranges, to accept the flow rather than to measure efficacy; there are no paid-effect experiments, and no claims of bias reduction, detection-rate improvement, or cost improvement are made.** The models used were Claude Opus 5.5 and Sonnet 5.5 (Bedrock), Gemini 3.8 Flash (through an OpenAI-compatible endpoint), Gemma 4, and Nemotron 3 Super and Qwen on a local LM Studio; OpenAI's own API (api.openai.com) and NVIDIA NIM have not yet been accepted on a real model. Each run's settings and results, and the acceptance of real tools and isolated infrastructure, are in the [validation log](docs/VALIDATION.md); local testing uses clearly labeled synthetic models/ranges.

## Opening the Console

Windows needs Python 3.12+ and Node 24. The first installation downloads pinned dependencies:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/setup.ps1
powershell -ExecutionPolicy Bypass -File scripts/start-local.ps1
```

The tool must be run from the source directory: catalogs, fixtures, and the UI build are not inside the Python package. To use the `vibe-audit` command, run `pip install -e .` in this directory; a wheel copied elsewhere will refuse to start.

Open the URL printed by the launcher terminal (`http://127.0.0.1:8000/#token=…`) and first pick 「合成示範」 (Synthetic demo in the English interface). The token is only used to establish a session; refreshing the same tab does not need to carry it again, and a new tab should reopen the launcher URL; a backend restart mints a new token, which can be pinned with `VIBEAUDIT_SESSION_TOKEN` (32–256 URL-safe characters). The console can save project/model settings, view the three reviews, threat/requirement/case traceability, evidence and usage, export JSON/Markdown/SARIF, and create remediation retests that preserve the original associations. The English／中文 button at the top right switches the interface language; the browser remembers the choice.

Windows natively does not run live isolated scans. For the real workflow, start on Linux or WSL2 following the [Linux setup guide](docs/LINUX_SETUP.md), using PostgreSQL, Docker, prepared model endpoints, and user-provided isolated staging.

## Capabilities and Boundaries

| Layer | Deliverable |
|---|---|
| Command core | FastAPI + LangGraph, PostgreSQL job ledger, independent supervisor/lease, resume and stop (resume re-checks the gates against stored run records, skipping completed phases and executions; the graph uses no checkpointer) |
| White-box | Same-scope three-model isolated initial review, evidence union, one Challenger round, source-citation verification, Semgrep/Gitleaks/OSV |
| Threat model | Its own JSON, assets/data flows/trust boundaries/Requirement, versions and sources, 462 canonical standard IDs |
| Web black-box | Controlled HTTP, ZAP requestor/passive, Schemathesis explicit examples, Playwright API, login/logout fixture |
| AI black-box | promptfoo local eval, PyRIT target, reset/cleanup protocol, five trials, independent tool events and sink receipts |
| Results | Evidence hash/attribution verification, status grading, gaps, traceability workbench, associated retests, three export formats |
| Comparative evaluation | Seven groups of fair-budget runners, synthetic plumbing and a local AST baseline, human ground-truth format; no real-model effectiveness conclusions |

Tool integrations use bounded, fixed cases. This version has no arbitrary site exploration, site-wide active fuzzing, arbitrary browser scripting, arbitrary shell, automatic patching/deployment, multi-tenant SaaS, or forensics-grade tamper-proof storage. See the [full delivery comparison](docs/DELIVERY.md).

## Architecture Overview

The diagram follows what the code actually does. The operator calls FastAPI from the local console; the live path follows the seven stages of the LangGraph graph in `workflow.py` in order, and a code gate decides at the end of each stage whether it may continue. Stages go through `stage_answers.py`, which decides who answers a role and whether the answer is kept; model answers come only through `answers.py`, which sends through `providers.py`; black-box requests reach the target only through the independent supervisor; runs, jobs, leases and evidence are written to `store.py`. Demo uses synthetic reviews and in-process fixtures and skips external scanners. Solid lines are control and data flow; dashed lines are model calls, event reporting and side-effect observation. Control/data planes and trust boundaries are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); API and module contracts are in [IMPLEMENTATION.md](IMPLEMENTATION.md).

```mermaid
flowchart TB
  OP(["Operator browser"])
  UI["React console<br/>frontend/src · Chinese/English switch i18n.ts"]
  API["FastAPI<br/>api.py · workspace_api.py<br/>session / CSRF / Host-Origin checks"]
  OP --> UI
  UI -->|"Open session: startup token; other API calls: cookie + CSRF"| API
  API -.->|"SSE progress events"| UI

  subgraph ENG["LangGraph (workflow.py)"]
    direction TB
    S0["① intake / preflight<br/>policy · staging · snapshot<br/>model probes · standards catalog version"]
    S1["② whitebox<br/>3 reviewers each read the redacted snapshot<br/>selected scanners run in sequence alongside reviews"]
    S2["③ adjudication<br/>evidence union · citation checks<br/>at most 1 challenger round"]
    S3["④ threat_model<br/>assets · trust boundaries · threats · Requirements<br/>policy.threat_gate checks standard IDs"]
    S4["⑤ case_design<br/>contracts · fixture_protocol<br/>policy.case_gate"]
    Q{"Live run with<br/>model-designed cases?"}
    S6["⑥ blackbox<br/>policy.authorize · worker_runtime"]
    S7["⑦ report<br/>verify evidence hashes · optional reporter only reorders within a severity"]
    S0 --> S1 --> S2 --> S3 --> S4 --> Q
    Q -->|"No"| S6
    S6 --> S7
  end

  API -->|"create run"| DB
  API -->|"start or resume: enter the stage graph"| S0
  API -->|"cancel run"| ENG
  Q -->|"Yes: stops at awaiting approval"| AP["Operator reviews and approves in the workbench<br/>POST /api/runs/{id}/approve-cases"]
  AP --> S6

  LLM["Model endpoints<br/>answers.py → providers.py (LiteLLM, no implicit fallback)"]
  S0 & S1 & S2 & S3 & S4 & S7 -.-> LLM

  SCAN["Isolated scanner worker<br/>worker_runtime.py · run_scanner<br/>Semgrep / Gitleaks / OSV"]
  S1 --> SCAN
  SCAN -->|"sandbox.py"| S2

  subgraph BOX["Black-box execution"]
    direction TB
    SUP["controller + independent supervisor<br/>worker_runtime.py · lease.py"]
    WK["Docker worker (network none)<br/>worker_entry.py · tool_runners.py"]
    SUP <-->|"Unix socket relay"| WK
  end
  S6 --> SUP
  TGT["Target staging<br/>or fixtures/web-api · ai-agent"]
  SUP -->|"exact METHOD/path · identity · IP · budget"| TGT
  TGT -.->|"side effects (fixture path)"| EC["effect_collector.py<br/>event sequence and sink receipts"]
  EC -.-> SUP

  DB[("store.py + traceability.py<br/>runs · jobs · leases · evidence<br/>PostgreSQL (production) / SQLite (demo)")]
  ENG <--> DB
  API <-->|"read runs and evidence<br/>export JSON / Markdown / SARIF"| DB
```

| Stage | Main modules | What it does and what gates it |
|---|---|---|
| ① intake / preflight | `preflight.py`, `api.py`, `policy.py`, `staging.py`, `snapshot.py`, `answers.py`, `catalog.py` | Creates the immutable manifest; copies the raw private staging and builds the redacted snapshot; probes model endpoints; records the standards catalog version; checks credential bindings and target IPs |
| ② whitebox | `whitebox.py`, `stage_answers.py`, `answers.py`, `snapshot.py`, `sandbox.py`, `worker_runtime.py` | 3 reviewers read the same redacted snapshot in parallel and each review is sealed; selected scanners run in sequence alongside reviews. Gitleaks alone reads the full staged copy. Semgrep and OSV read the copy excluding secret files; `policy.whitebox_gate` |
| ③ adjudication | `adjudication.py`, `stage_answers.py`, `answers.py` | Keeps the union of all claims, checks source citations, at most 1 challenger round; no majority vote |
| ④ threat_model | `threat_model.py`, `stage_answers.py`, `answers.py`, `policy.py`, `catalog.py` | Builds assets, trust boundaries, data flows, threats and Requirements; `policy.threat_gate` checks standard IDs and versions |
| ⑤ case_design | `case_design.py`, `stage_answers.py`, `answers.py`, `contracts.py`, `request_rules.py`, `fixture_protocol.py`, `policy.py` | Fixed cases written by the operator or designed by a model; header names are canonicalized; each case is sealed with its request plan (every step's method, path, identity, headers, body and source); `policy.case_gate` checks traceability, oracles, run scope and identities |
| Approval | `api.py` (approve-cases) | A live run with model-designed cases stops at awaiting approval; the first request goes out only after the operator approves that sealed set |
| ⑥ blackbox | `blackbox.py`, `policy.py`, `request_rules.py`, `worker_runtime.py`, `lease.py`, `worker_entry.py`, `target_transport.py`, `tool_runners.py`, `adapters.py`, `fixture_protocol.py`, `effect_collector.py` | Every request must be a step of its case's request plan and is checked by the supervisor for lease, method/path, identity, IP and budget before it reaches the target; results are pass / fail / inconclusive / blocked / execution_error / outcome_unknown |
| ⑦ report | `report_stage.py`, `reporting.py`, `stage_answers.py`, `answers.py`, `store.py`, `traceability.py` | Verifies evidence hashes; an optional reporter can only reorder existing findings within a severity; `api.py` rechecks evidence on export. `reporting.py` derives `report_summary` and renders Markdown and SARIF |

### Repository Layout

```text
MultiAgentBeta/
├── backend/vibe_audit/            # Python package (pip install -e . provides the vibe-audit command)
│   ├── __main__.py                #   starts uvicorn (127.0.0.1 only) and prints the URL with the token
│   ├── api.py                     #   FastAPI: session/CSRF/Host-Origin, runs, approve-cases, SSE, evidence, reports, static UI
│   ├── workspace_api.py           #   projects, model templates, standards catalog, trace, retest, decisions, cleanup attestation
│   ├── calibration_api.py         #   the console's calibration rounds: datasets, creation, probes before a start, the background run, cancel, SSE progress, export, delete, closing after a restart (#284)
│   ├── service.py                 #   Engine coordination and stage dispatch
│   ├── lifecycle.py               #   Attempt outcomes, cancellation and cleanup
│   ├── preflight.py               #   Preflight checks and source snapshots
│   ├── whitebox.py                #   Scanning and independent review
│   ├── adjudication.py            #   Claim merging and adjudication
│   ├── threat_model.py            #   Threat modeling and freezing
│   ├── case_design.py             #   Case design and sealing
│   ├── blackbox.py                #   Approval checks, dispatch and journaling
│   ├── report_stage.py            #   Evidence integrity and report attribution
│   ├── workflow.py                #   LangGraph ordering and resume
│   ├── interruption.py            #   Interrupted job reconciliation
│   ├── closeout.py                #   Final persistence and retest write-back
│   ├── reporting.py               #   Markdown (Chinese/English) and SARIF 2.1.0 report rendering and escaping
│   ├── answers.py                 #   One paid model answer: reservation, metering, validation and retry, fallback answers, model probes
│   ├── stage_answers.py           #   Stage answers: who answers each role, kept only after the stage's checks pass and reused on resume
│   ├── providers.py               #   The send-once LiteLLM port, credential origin binding, no implicit fallback
│   ├── messages.py                #   Traditional Chinese wording of error messages (detail_zh, error_zh)
│   ├── diagnostics.py             #   local diagnostics: failures reported in fixed words log their type and location (vibe-audit.log)
│   ├── settings.py                #   the backend process's VIBEAUDIT_* settings, read and checked once (token, data dir, database, console origins, source roots, catalog and config paths)
│   ├── staging.py / snapshot.py   #   raw private staging (for scanners) and redacted snapshot (for models)
│   ├── sandbox.py                 #   white-box scanner path checks, bounds and result parsing
│   ├── catalog.py                 #   standard IDs and source pins
│   ├── contracts.py / policy.py   #   case contract; manifest, white-box, threat and case gates, authorize
│   ├── domain.py / schemas.py     #   data model and JSON schemas
│   ├── adapters.py                #   origin and credential bindings, request assembly, bounded case execution and oracle evaluation
│   ├── target_transport.py        #   IP-pinned single-hop HTTP(S) transport and credential redaction
│   ├── request_rules.py           #   request rules: what a request to the target may look like and whether it may be sent (headers, path, identity, scope, provenance)
│   ├── fixture_protocol.py        #   reset/setup/cleanup protocol, test identities
│   ├── fixture_steps.py           #   Shared request sequences and observations
│   ├── effect_collector.py        #   independent event sequence and sink receipts
│   ├── worker_runtime.py          #   controller + independent supervisor, run_scanner, run_case
│   ├── worker_entry.py            #   host supervisor, Docker API and Unix socket broker
│   ├── container_worker.py        #   minimal in-container worker entry point and loopback HTTP relay
│   ├── tool_runners.py            #   fixed black-box tool runs: ZAP/Schemathesis/Playwright/promptfoo/PyRIT
│   ├── lease.py                   #   capability/lease ledger, renewal and revocation
│   ├── store.py / traceability.py #   PostgreSQL/SQLite storage, versioned entities and evidence links
│   ├── progress.py                #   progress feed: woken by commits and ended attempts, hands a run's events over by seq and tells when it ends
│   ├── resource_manifest.py       #   scanner resource version records
│   ├── benchmark.py / benchmark_matching.py  # separate comparative-evaluation tool (not part of an assessment)
│   └── tokenizers/                #   offline tiktoken vocabulary and license
├── frontend/                      # React + TypeScript + Vite console
│   ├── src/                       #   App.tsx (shell), run-detail.tsx, create-form.tsx, capabilities.tsx (the three screens), ui.tsx (shared pieces and labels), extensions.tsx, api.ts, types.ts, i18n.ts (language switch), messages.ts (engine messages in Chinese), styles
│   ├── tests/                     #   vitest unit and component tests (happy-dom simulated browser, no backend)
│   ├── scripts/                   #   contract-smoke, browser-smoke, check-i18n, check-messages
│   └── dist/                      #   built UI, served by FastAPI on the same origin
├── tests/                         # pytest (45 files, including test_bilingual_docs.py for bilingual docs and the Hypothesis property tests in test_properties.py)
├── catalogs/                      # ASVS 5.0.0, WSTG 4.2, LLM 2026, Agentic 2026 standard JSON and manifest
│   └── sources/                   #   original standard content and licenses
├── fixtures/                      # scanner rules and settings (Semgrep, Gitleaks, OSV)
│   ├── web-api/                   #   TypeScript Web API synthetic target (BOLA case)
│   └── ai-agent/                  #   Python AI agent synthetic target
├── deploy/                        # postgres.compose.yml
│   ├── worker/                    #   worker and tool image Dockerfiles, locks, runtime.example.json
│   └── scanners/                  #   Gitleaks and OSV images
├── benchmarks/                    # comparison design, synthetic-v1, examples/, results-local/, results-synthetic/
├── docs/                          # ARCHITECTURE, LINUX_SETUP, DOCKER_INTEGRATION_TESTING, VALIDATION, DELIVERY, SOURCES,
│                                  #   VIBESEC_ADVISORIES, threat-model.yaml, run-input.schema.json, receipts, screenshots, history/, adr/
├── scripts/                       # setup/start-local, dev-env, verify, contract-smoke, provision-runtime/offline-db, package-release, hash-lock,
│                                  #   redact-receipts, summarize-validation, refresh-catalog, render-sample-report, mutation-test, dependency-drift, image-audit, reanchor-doc-refs, check-line-endings, retry-rate-limited, git-hooks/pre-commit (the manifest and line-ending checks, the documentation tests and doc line references)
├── .github/workflows/ci.yml       # backend (Python 3.12/3.13/3.14: ruff, mypy, pytest + PostgreSQL, contract smoke), frontend (typecheck, ESLint, vitest, check:i18n, check:messages, build parity, manifest), OSV advisories for every lock file (every push and pull request), doc line references (pull requests) and the full test suite on Windows
├── .github/workflows/integration.yml  # Docker worker, scanner, tool, fixture and full-pipeline integration tests on images built from deploy/
├── .github/workflows/mutation.yml     # mutmut mutation testing: every mutant of the gate and parser modules must be caught (scripts/mutation-test.py)
├── .github/workflows/mutation-pr.yml  # a pull request mutates only the functions it changed (scripts/mutation-test.py --changed)
├── .github/workflows/dependency-drift.yml  # weekly: pins behind their registries and OSV advisories (scripts/dependency-drift.py)
├── .github/workflows/image-audit.yml # check final inventories and advisories on image PRs, weekly and before release
├── .github/workflows/release.yml   # v* tags require CI, image and environment checks before packaging, verification, attestation and drafting
├── .claude/                       # SessionStart hook: builds .venv when a local or cloud session starts and points an unset core.hooksPath at scripts/git-hooks (excluded from releases)
├── CLAUDE.md                      # development guide (excluded from releases)
├── IMPLEMENTATION.md              # API and module contracts
├── GLOSSARY.md                    # Project terms (model answer, stage answer, reservation, fallback answer)
├── CODING_STANDARDS.md            # judgement calls for code review (what no tool catches)
├── README.md · LICENSE · NOTICE
├── pyproject.toml · requirements.lock.txt · requirements.dev.lock.txt · requirements.mutation.lock.txt · requirements.audit.lock.txt   # pinned, hash-checked dependencies: the first is everything the product runs, the second the test and lint tools (installed with the first to run the tests), the last two only for mutation testing and pip-audit
└── source-manifest.sha256         # hash list of every tracked file (scripts/package-release.py; a release also gets CycloneDX SBOMs for the release, tool image and scanner executables, inside the zip and beside it)
```

## Security Policy

- Without a complete three-model initial review, a valid threat model, traceable Requirements, and Oracles, the black-box cannot obtain permissions.
- Source code is mounted only into white-box workers; the black-box runs under a different UID with no Docker socket, host secrets, or source code, and the container network is none.
- All target requests go through an independent broker; exact METHOD/path, IP, identity, case hash, lease, budget, and optional deployment headers are checked every time. Redirects are refused. An HTTPS target's certificate is verified against the system CAs plus the run's optional private CA (the manifest's `target_ca_pem`, which accepts only PEM CA certificates up to 64 KiB); one that no trusted CA signs, or whose hostname does not match, is refused (`tls_untrusted`).
- Credentials may only be referenced by VIBEAUDIT_* environment variable names, and cannot be this tool's own settings (database URL, launcher token, etc.) or aliases of them; target credentials are injected by the supervisor and are not handed to the tools. local_only accepts only explicitly loopback model endpoints. A model key is sent only to the origins the operator binds it to in VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS (comma-separated `NAME=origin` entries); a request cannot change that. VIBEAUDIT_OPENAI_API_KEY and VIBEAUDIT_ANTHROPIC_API_KEY are bound to their vendors' endpoints by default. The same variable or value cannot be both a model key and a test identity credential; a key bound in VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS (or bound by default) cannot be a test identity credential even when the run's models do not use it. A test identity's credential likewise goes only to the target origins it is bound to in VIBEAUDIT_TARGET_CREDENTIAL_ORIGINS (comma-separated `NAME=origin` entries; a name may be listed for several origins), and nothing is bound by default: preflight refuses a live run that uses an unbound test identity, and the supervisor checks the binding again before sending.
- Model-designed cases may use only test identities the operator marks model_selectable, and their header values are single values from fixed vocabularies, with no lists or q parameters (If-Match, for example, can only be `*`), and only the values the operator lists for that endpoint in a JSON object at the end of its allowed-request line (`allowed_requests[].model_headers` in the API, for example `GET /api {"Accept":["application/json"]}`); an endpoint with no list takes no model header; each header name has one spelling and the names are sent in sorted order, a name repeated in another letter case is refused, and the supervisor checks the same vocabulary again before sending. On a fixture path a model-written body goes only to an endpoint the operator marks with `model-body` at the end of its allowed-request line (`"model_body": true` in the API). A live run with model-designed cases first stops at "awaiting approval"; the operator reviews the method, path, headers, body and identity in the workbench and approves that sealed set before the first request is sent. Operator-written cases are not restricted this way. Target IPs cannot be cloud metadata, link-local, unspecified or multicast addresses, and preflight refuses a target that would reach this console or its database.
- The redacted model snapshot is derived from private staging. Cleanup runs at the end of each attempt and at startup, with a warning on failure; on resume it is re-copied and must be exactly identical to the frozen state. Source reads are capped, and redaction and route extraction are heuristic; the operator can list exact synthetic test credentials (`unredacted_literals`), and only an identical value stays unredacted and is sent to the models as written, the report records how many in its header and as its first capability limit, and preflight refuses one equal to a model key; skipped directories (build, dist, node_modules, .git, symlink) and the unknowns a model states (unknown business rules among them) are capability limits, while source files nobody read (past a limit, not UTF-8 text, a link named as source) remain as gaps.
- Textual claims, HTTP status codes, scanner exit 0, and model consensus cannot alone prove security. Control or observation failures cannot be judged as passes.
- Interruptions after submission are marked outcome_unknown and are not replayed automatically. Stopping revokes network access first; unconfirmed cleanup still shows as incomplete.
- loopback single-user session: establishing a session requires the launcher token (other processes on the same machine cannot obtain a session on their own and then probe models or read evidence). Cookies are not port-scoped, so every subsequent API request (including reads) additionally requires a CSRF token that exists only in that tab's sessionStorage; other local services the browser has opened cannot use it even if they obtain the cookie. Host/Origin protections are also in place, and every protected /api route checks the session and CSRF token itself rather than relying on the middleware alone. At most 8 sessions exist at once; a session ends after 1 hour idle or 8 hours, and the workbench can log out; once a session ends, by timeout or logout, the console drops its CSRF token and startup token and returns to the screen asking for the startup URL; the API can end every session at once, which also replaces a generated startup token and prints the new one. Each recent wrong startup token slows the next wrong answer (up to 5 seconds); the right token is never held back. A custom VIBEAUDIT_SESSION_TOKEN must be random (for example `python -c "import secrets; print(secrets.token_urlsafe(32))"`); repeated characters or patterns are refused. On Linux the data directory (VIBEAUDIT_DATA_DIR) is owner-only (0700), and the service does not start if it cannot be made so; a failure the API or a report describes in fixed words is explained by its exception type and code location (never its message or values) in vibe-audit.log inside the data directory (0600), which stays on this machine; Windows runs only the synthetic demo, and the directory keeps the ACL it inherits. Tested text is presented as untrusted data. Do not expose the console directly to the internet.

Containers, the database, and control-process administrators are trust boundaries; this tool cannot restrict all outbound traffic from external staging, nor can it guarantee finding all vulnerabilities.

## Documentation and Development

- [Deployment and configuration](docs/LINUX_SETUP.md)
- [Docker integration testing](docs/DOCKER_INTEGRATION_TESTING.md) / [Worker images](deploy/worker/README.md)
- [Frontend build and connection behavior](frontend/README.md)
- [Architecture and methodology](docs/ARCHITECTURE.md)
- [API and module contracts](IMPLEMENTATION.md) / [Glossary](GLOSSARY.md) / [Code review standards](CODING_STANDARDS.md)
- [Delivery comparison](docs/DELIVERY.md) / [Validation log](docs/VALIDATION.md)
- [Bias-reduction comparison design](benchmarks/README.md)
- [Sources and license](docs/SOURCES.md) / [NOTICE](NOTICE)
- [Synthetic sample report (Chinese and English)](docs/sample-report.md)

```powershell
$env:PYTHONPATH = 'backend'
.venv/Scripts/python.exe -m pytest tests -q
cd frontend
npm.cmd run build
```

Without a test environment with Linux/PostgreSQL/pinned images, the corresponding integration tests explicitly skip. Skipped must not be treated as verification passed.

Mutation testing (Linux, offline): `python -m pip install --require-hashes -r requirements.mutation.lock.txt`, then `python scripts/mutation-test.py`. mutmut changes one operator, constant or branch of `policy.py`, `adapters.py`, `target_transport.py`, `request_rules.py`, `answers.py`, `stage_answers.py`, `catalog.py`, `lease.py`, `snapshot.py` and `messages.py` at a time and runs the unit tests that cover that function (the end-to-end suites are left out for run time; ci.yml still runs them); a change the tests still pass, or that no test reaches, is a blind spot: the script lists them and exits non-zero when any module exceeds the ceiling recorded in `tests/mutation-baseline.json`. `tests/test_properties.py` checks properties of the pure functions (redaction, origin parsing, hashes, IP rules, message table, route extraction, header checks) over inputs Hypothesis generates, offline as well. The lease tests run once on SQLite and once on PostgreSQL (when `VIBEAUDIT_TEST_DATABASE_URL` is set; each test gets its own database), so a lock or clock change that only shows on PostgreSQL is caught too. `.github/workflows/mutation.yml` does the same weekly; on a pull request `.github/workflows/mutation-pr.yml` runs `python scripts/mutation-test.py --changed origin/main`, which mutates only the functions the diff touched and lets none of them exceed the count the baseline records for it (a new function must let none), so a change to functions alone has its answer in minutes. When a test file changed, was deleted or was given other modules in the table (a helper such as `tests/fakes.py` counts for each test file that imports it), the modules `[tool.vibeaudit.mutation.tests]` says it tests are mutated whole against their module ceilings, so a loosened test is caught too; that runs whole modules and can take tens of minutes, and `tests/test_properties.py` covers seven of them, close to a full run. A changed function inside them is still held to its own ceiling. The comparison is against the commit where the branch left main (the merge base). The trigger paths are those ten modules, `tests/**` and `pyproject.toml` (which holds the test selection and the table), and `tests/test_mutation_gate.py` keeps them equal; whole modules can come close to a full run, so the timeout is 330 minutes as in `mutation.yml`, and a manual dispatch compares with the default branch. The pull-request `mutation-pr.yml` is on by default and turns off only when the repository variable `VIBEAUDIT_MUTATION` is `false`; the weekly `mutation.yml` is off by default and runs on its own only when the variable is `true`. A manual dispatch always runs either. Dependency drift (needs the network): `python scripts/dependency-drift.py` reads `requirements.lock.txt`, `requirements.dev.lock.txt`, `requirements.mutation.lock.txt`, `requirements.audit.lock.txt`, `frontend/package-lock.json` and the tool image's `python-requirements.txt`, `python-build-requirements.txt` and `package-lock.json` under `deploy/worker/locks`, asks PyPI and the npm registry for the latest release and OSV for advisories against the pinned versions, and prints a Markdown report (`--all` lists every pin, `--json` the data); unaccepted advisories, invalid exceptions and incomplete checks fail the command. Use `--inventory` separately for JSON maintenance signals including deprecations and latest releases older than 730 days. Review these manually. Neither command upgrades packages. `.github/workflows/dependency-drift.yml` writes the report to the job summary weekly; `--advisories` asks OSV only, without the latest releases, and the advisories job in `ci.yml` runs it on every push and pull request, so a new advisory does not wait for the weekly report. The core is Apache-2.0; external tools, rules, models, and standard content retain their original licenses.
