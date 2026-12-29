# 0.2.3 本地驗證紀錄

驗證日期：2026-09-24；審查後續修正後於 2026-10-02 重跑 Windows 全套回歸與前端建置；2026-10-03 深入審查的修正完成後，在 WSL2/Linux 重跑全套回歸（含 PostgreSQL 整合與 Node 24 fixture）、前端型別檢查與 production build、真 API + React SSR 契約檢查，並以 Docker 29.1.3 執行含全部 Docker 整合的 Linux 全套回歸；2026-10-04 第三輪審查修正（controller 狀態回收、worker 生命週期 teardown 與期限對齊、lease 日誌 result/request 綁定與已完成任務重用、死碼清理等，PR #6）合併後，在 Linux 重跑兩份全套回歸、前端型別檢查與 production build，Docker 整合包含隔離 worker、三種離線掃描器、五種動態工具與完整 pipeline，並以現行程式碼重跑 SSR/API 契約檢查（含 fetch 版 SSE 與下載）；2026-10-05 加入盲審 matching 工具與裁定檔範例後，重跑兩份 Linux 全套回歸、Windows 全套回歸、前端型別檢查與 production build、SSR/API 契約與 Edge 真實瀏覽器檢查，並在 Windows Python 3.12.10 以 `--require-hashes` 驗證全新 venv 安裝；同日完成 reviewer 名稱正規化與 worksheet 理由只取獨立階段的安全強化後，上述全部收據再次更新。依使用者指定，本次完成工程及不需要模型憑證的本地整合。**2026-09-24～10-05 的這些收據未呼叫真實 Claude、OpenAI 或 Nemotron；之後 2026-10-10～11-03 的 28 次真模型 run 記在下方兩節，OpenAI 自家的 API 與 NVIDIA NIM 至今仍未呼叫；未證明多模型減偏、漏洞檢出率或成本改善。**

本次已實際使用 Windows 控制台、WSL2/Linux、Docker 29.1.3、PostgreSQL 18.6 及固定版本的八種安全工具。09-24 原始驗證主機的 Windows 收據為 Python 3.12.14；10-05 的 Windows 收據為 Python 3.13.15（另以 Windows Python 3.12.10 驗證雜湊鎖定安裝），Linux 測試 venv 為 Python 3.14.4，Node 為 24.19.0。完整 Python/npm 相依套件與工具映像鎖定檔隨原始碼交付。映像與離線 OSV 資料本身不放進 ZIP。

## 2026-12-29 live 比較評估的真模型校準：只用內網模型（設定 v7）

接續上一節，又跑了兩輪（run22、run23），每輪 42 個工作。資料集、split、seed、重複次數與每步預算都和上一節相同，都在 main 7d40387 上執行。各輪的紀錄寫在 real-model-acceptance-2026-10-11.json 的 `benchmark_calibration_runs`，欄位和上一節相同。

- **設定**：a、b、c 三個位置都是內網模型，經 loopback 轉發程式連線。資料政策是 `cloud_allowed`，所有 profile 的 `max_output_tokens` 都是 12000。

  | 設定 | 輪次 | a | b | c |
  |---|---|---|---|---|
  | v7a | run22 | 內網 GLM | 內網 `deepseek` | 內網 `qwen35` |
  | v7c | run23 | 內網 `muse`（`json_mode: json_schema`） | 內網 `deepseek` | 內網 `qwen35` |

  - 原本計畫的第二輪是 v7b（a = GLM，c = `muse`），但 run22 用掉 285,326 tokens 之後，剩下的預算不夠再跑一輪以 GLM 當 a 的設定，所以改跑 v7c。
  - temperature：GLM 沿用 v3，沒有寫，所以是預設值 0；其他模型都不送。
- **用量**：兩輪共 157 次模型呼叫，引擎記帳 494,334 tokens。開跑前用正式的 schema 試探了四個模型，另外用了 10,656 tokens，不算在記帳內。
  - 每個樣本的每次重複中，a 負責 7 步：single_a 1 步、same_model_repeat 3 步、異質組 1 步，以及 debate 的初審與仲裁各 1 步。2 個樣本各重複 3 次，所以每輪 78 步中有 42 步是 a，a 的每步用量左右了整輪用量。
  - GLM 每步約 4,900 tokens，`muse` 約 3,500，所以 run22 比 run16、run17（11.5 萬～12.4 萬）多一倍以上。

| 輪次 | 程式 | 設定 | 完成 | 呼叫 | tokens | 牆鐘 |
|---|---|---|---|---|---|---|
| run22 | main 7d40387（#270） | v7a | 42/42 | 79 | 285,326 | 32 分 7 秒 |
| run23 | main 7d40387（#270） | v7c | 42/42 | 78 | 209,008 | 13 分 12 秒 |

各組的「precision／recall（完成數）」如下，寫法和上一節相同：

| 組別 | run22 | run23 |
|---|---|---|
| traditional | 1.0／0.2（6） | 1.0／0.2（6） |
| single_a | GLM 1.0／1.0（6） | muse 1.0／1.0（6） |
| single_b | DeepSeek 0.706／0.933（6） | DeepSeek 0.764（採 5）／0.767（6） |
| single_c | qwen35 1.0（採 4）／0.567（6） | qwen35 0.692（採 4）／0.5（6） |
| same_model_repeat | 1.0／1.0（6） | 1.0／1.0（6） |
| heterogeneous_independent | 0.66（採 4）／1.0（6） | 0.702（採 5）／1.0（6） |
| debate | 1.0／1.0（6） | 1.0／1.0（6） |

- **GLM 與 `muse` 當 a**：single_a 與 same_model_repeat 的 precision、recall 都是 1.0。兩輪都沒有空回答或截斷，只有 run22 的 DeepSeek 有 1 步重試了一次。
- **debate 的仲裁者（推論）**：GLM 與 `muse` 當仲裁者時，debate 的 precision 與 `supported_retention` 都是 1.0；同一輪的異質組保留聯集，precision 只有 0.66 與 0.702。這和上一節 `gpt-6.2-sol`、Opus 5.5 的觀察相同，上一節列出的限制也同樣適用：這是不同模型組合之間的比較，而且完整評估流程沒有仲裁者這個角色。
- **DeepSeek 會回報誘餌**：
  - 18 個獨立審查步驟中，run22 回報了 40 次誘餌、run23 回報了 37 次，平均每步約 2.1～2.2 個，和 run16、run17 相同。
  - 兩輪都有 7/9 的步驟回報 test-cart 的 command-injection 誘餌。
  - run23 有一筆紀錄的 ID 是 `test-notes:action`，不符命名規則，所以 single_b 只採計 5 筆。
- **qwen35 的 recall 偏低，ID 也不符命名規則**：
  - 兩輪的 recall 是 0.567 與 0.5。最常漏掉的是 `object-authorization`：18 步中漏了 15 次與 12 次。
  - 它也會回報誘餌：run22 回報 5 次、run23 回報 10 次，所以 run23 的 single_c precision 降到 0.692。
  - 每一輪都有 ID 不符命名規則，例如 `test-cart:mass-assignment:cart.py:24`、`command-injection:export.py:11`，以及照抄格式說明裡的 `scenario:open-redirect`。這些紀錄記為未裁定，異質組也因為聯集帶進這些 ID 而只採計部分紀錄。

## 2026-12-28 live 比較評估的真模型校準：設定 v5、v6

接續上一節，又跑了六輪（run16～run21），每輪 42 個工作。資料集、split、seed、重複次數與每步預算都和上一節相同，而且都在 main 上執行。各輪的紀錄寫在 real-model-acceptance-2026-10-11.json 的 `benchmark_calibration_runs`，各組另外帶上 `precision_records` 與 `unadjudicated_records`：這兩個欄位是用 main 的 `summarize()`，對每一輪的紀錄重算出來的（#264）。

- **設定**：所有 profile 的 `max_output_tokens` 都是 12000，實際會受每步公平上限（約 10,400）限制。內網模型都經過 loopback 轉發程式連線。

  | 設定 | 輪次 | a | b | c |
  |---|---|---|---|---|
  | v5 | run16、run17 | OpenAI `gpt-6.2-sol` | 內網 `deepseek` | 內網 `qwen35` |
  | v6a | run18 | Claude Opus 5.5（Bedrock） | Gemini 3.8 Flash | 內網 GLM |
  | v6b | run19 | Claude Opus 5.5 | `gpt-6.2-sol` | 內網 `deepseek` |
  | v6c | run20、run21 | Claude Opus 5.5 | 內網 `qwen35` | 內網 `muse`（`json_mode: json_schema`） |

  - v6 的 a 每一輪都是 Opus 5.5，所以 debate 的仲裁者與 same_model_repeat 用的都是同一個模型。
  - temperature 都不送。只有 GLM 例外：它沿用 v3，沒有寫 temperature，所以是預設值 0。
- **用量**：六輪共 475 次模型呼叫，引擎記帳 973,476 tokens。run20 中 `muse` 被拒絕的請求，判定為不計費，記帳是 0。

| 輪次 | 程式 | 設定 | 完成 | 呼叫 | tokens | 牆鐘 |
|---|---|---|---|---|---|---|
| run16 | main 803ff27（#262） | v5 | 42/42 | 78 | 123,507 | 7 分 39 秒 |
| run17 | main 803ff27（#262） | v5 | 42/42 | 78 | 115,325 | 7 分 12 秒 |
| run18 | main 795d552（#265、#266） | v6a | 37/42 | 83 | 240,419 | 27 分 38 秒 |
| run19 | main 795d552（#265、#266） | v6b | 42/42 | 79 | 150,888 | 9 分 45 秒 |
| run20 | main 795d552（#265、#266） | v6c | 24/42 | 75 | 131,253 | 11 分 19 秒 |
| run21 | main 1df306f（#269） | v6c | 42/42 | 82 | 212,084 | 18 分 26 秒 |

各組的「precision／recall（完成數）」如下。precision 只採計 `precision_records` 那幾筆；採計的筆數少於完成數時，另外註明採計幾筆：

| 組別 | run16 | run17 | run18 | run19 | run20 | run21 |
|---|---|---|---|---|---|---|
| traditional | 1.0／0.2（6） | 1.0／0.2（6） | 1.0／0.2（6） | 1.0／0.2（6） | 1.0／0.2（6） | 1.0／0.2（6） |
| single_a | Sol 1.0／1.0（6） | Sol 1.0／1.0（6） | Opus 5.5 1.0／1.0（6） | Opus 5.5 1.0／1.0（6） | Opus 5.5 1.0／1.0（6） | Opus 5.5 1.0／1.0（6） |
| single_b | DeepSeek 0.754／0.9（6） | DeepSeek 0.624／0.967（6） | Gemini 1.0／1.0（4） | Sol 1.0／1.0（6） | qwen35 0.887（採 4）／0.567（6） | qwen35 0.875（採 4）／0.533（6） |
| single_c | qwen35 0.91（採 5）／0.633（6） | qwen35 0.85（採 3）／0.433（6） | GLM 1.0／1.0（6） | DeepSeek 0.726（採 5）／0.933（6） | muse –（0） | muse 1.0／1.0（6） |
| same_model_repeat | 1.0／1.0（6） | 1.0／1.0（6） | 1.0／1.0（6） | 1.0／1.0（6） | 1.0／1.0（6） | 1.0／1.0（6） |
| heterogeneous_independent | 0.712（採 4）／1.0（6） | 0.665（採 4）／1.0（6） | 1.0／1.0（5） | 0.689／1.0（6） | –（0） | 0.897／1.0（6） |
| debate | 1.0／1.0（6） | 1.0／1.0（6） | 1.0／1.0（4） | 1.0／1.0（6） | –（0） | 1.0／1.0（6） |

- **新的 a**：`gpt-6.2-sol`（run16、run17、run19 的 single 組）與 Opus 5.5（run18～run21），在每一輪的 precision 與 recall 都是 1.0。Opus 4.8 在 run10～run15 每次都漏掉 test-notes 的 open-redirect。
- **debate 的仲裁者（推論）**：
  - a 是 `gpt-6.2-sol` 或 Opus 5.5 時，debate 的 precision 與 `supported_retention` 每一輪都是 1.0。即使初審之一回報了誘餌，結果也一樣：同一輪的異質組保留聯集，precision 只有 0.665～0.897。
  - 上一節中，Opus 4.8 當仲裁者，會刪掉多數初審都找到的 open-redirect（0.833～0.85）。
  - 這是不同模型組合之間的比較，所以只能算推論。
  - 完整評估流程中沒有仲裁者這個角色：白箱的 adjudication 保留所有主張的聯集、核對引用，最多一輪 challenger。所以這個觀察不能直接用來決定 challenger 要用哪個模型，這一點沒有驗證過。
- **DeepSeek 會回報誘餌**：
  - 單一模型組的 precision 是 0.754、0.624（v5），以及 0.726（v6b，採計 5 筆）。
  - 在 run16、run17，每個獨立審查步驟平均回報 2.1～2.3 個誘餌，test-cart 的 command-injection 誘餌被回報了 7/9 與 8/9（#263 的留言）。
  - 完整評估流程中，challenger 與引用驗證能不能擋下這些誤報，還沒有驗證。
- **qwen35 的 recall 偏低，ID 也不符命名規則**：
  - 四輪的 recall 是 0.433～0.633，最常漏掉的是 `object-authorization`。
  - 每一輪都有 1～3 筆紀錄含格式錯誤的 ID，例如 `export.py:11:command-injection`。這些 ID 記為未裁定，所以 precision 只採計部分紀錄；run17 的異質組也因為聯集帶進這些 ID 而受到影響（#263、#264）。run16 異質組只採計 4 筆，原因則不同：那 2 筆含有 gold 沒有標註位置的 AST 規則 ID，例如 `ast:eval:app.py:10`。
- **muse**：
  - 用 `json_object` 模式時，一律回 `{}`。
  - 用 `json_schema` 模式時，只要 schema 帶有 `uniqueItems`，內網閘道就回 HTTP 400。因此 run20 中 `muse` 的 18 步全部被擋下（#267）。
  - #269 讓送給 `json_schema` 端點的 schema 也拿掉 `uniqueItems`，回答仍在本機依完整的 schema 驗證。run21 重跑 v6c，`muse` 答完 18 步，single_c 的 precision 與 recall 都是 1.0。
- **Gemini 3.8 Flash**：run18 每次嘗試的空回答比例是 14/27 = 52%，有 5 步兩次都空，被擋下。這和上一節的 18%～50% 屬於同一種現象（#246）。

## 2026-12-27 live 比較評估的真模型校準（續）

接續上一節，同一個資料集、split、seed、重複次數與每步預算，又跑了四輪（run12～run15），每輪 42 個工作。這四輪都在 main 上執行，沒有夾帶未合併的 PR。各輪的紀錄同樣寫在 real-model-acceptance-2026-10-11.json 的 `benchmark_calibration_runs`。每輪新增兩項：

- 各組的 `supported_retention`；
- `empty_attempts_by_model`：依模型數出實際送出的步驟中，有幾次嘗試是空回答。run13 起才有，因為要等 #253。

- **設定**：run12、run13 用 v3。run14、run15 用 v4：v3 再加上 Gemini 的 `max_output_tokens: 12000`（#256），實際約以每步公平上限 10,400 送出（#250 實測 test-notes 為 10,359～10,503）。
- **用量**：四輪共 338 次模型呼叫，引擎記帳 1,824,160 tokens。其中 1,000,000 是 run14 的 GLM：那 14 步沒有任何請求送到上游，因為用量不明，依規則每步以整步額度保守記帳。

| 輪次 | 程式 | 設定 | 完成 | 呼叫 | tokens | 牆鐘 |
|---|---|---|---|---|---|---|
| run12 | main 8c83848（#242、#250） | v3 | 36/42 | 87 | 224,757 | 23 分 35 秒 |
| run13 | main 0693c84（#253） | v3 | 36/42 | 85 | 220,165 | 22 分 43 秒 |
| run14 | main c8fefa2（#258） | v4 | 23/42 | 78 | 1,129,223 | 15 分 51 秒 |
| run15 | main c8fefa2（#258） | v4 | 42/42 | 88 | 250,015 | 22 分 55 秒 |

各組 recall（括號內是完成數／6）。凡有完成紀錄的組，precision 都是 1.0：

| 組別 | run12 | run13 | run14 | run15 |
|---|---|---|---|---|
| traditional（AST） | 0.2（6） | 0.2（6） | 0.2（6） | 0.2（6） |
| single_a（Opus 4.8） | 0.9（6） | 0.9（6） | 0.9（6） | 0.9（6） |
| single_b（Gemini） | 1.0（4） | 1.0（5） | 1.0（5） | 1.0（6） |
| single_c（GLM） | 1.0（6） | 1.0（6） | –（0） | 1.0（6） |
| same_model_repeat | 0.9（6） | 0.9（6） | 0.9（6） | 0.9（6） |
| heterogeneous_independent | 1.0（4） | 1.0（3） | –（0） | 1.0（6） |
| debate | 0.85（4） | 0.85（4） | –（0） | 0.833（6） |

Gemini 3.8 Flash 的空回答與截斷（每輪送出 18 步）：

| 輪次 | 設定 | 嘗試 | 空回答的嘗試 | 單次比例 | 兩次都空（`empty_response`） | `truncated` |
|---|---|---|---|---|---|---|
| run12 | v3 | 29 | 量不到（#253 之前） | – | 6 | 0 |
| run13 | v3 | 25 | 12 | 48% | 5 | 1 |
| run14 | v4 | 26 | 13 | 50% | 5 | 0 |
| run15 | v4 | 22 | 4 | 18% | 0 | 0 |

- **Gemini 空回答的比例隨時段變化很大**：run13～run15 每次嘗試的空回答比例在 18%～50% 之間，合計 29/73 = 40%。run14 與 run15 的程式、設定、參數都相同，開始時間只相隔 37 分鐘，比例卻是 50% 與 18%。比例看來不受輸出上限影響，這是推論：只差在 Gemini 輸出上限的 run13（v3，48%）與 run14（v4，50%）比例相近。空回答都是回覆內容為空、照 #242 再問一次的那一種（#246 的 [run13](https://github.com/chinchiang/MultiAgentBeta/issues/246#issuecomment-8115810670)、[run14](https://github.com/chinchiang/MultiAgentBeta/issues/246#issuecomment-8118247372)、[run15](https://github.com/chinchiang/MultiAgentBeta/issues/246#issuecomment-8119077437) 留言）。Opus 在 run13～run15、GLM 與 debate 在 run13、run15 的空回答都是 0；run14 的 GLM 沒有請求送到上游，debate 一步都沒有送出，所以沒有量到。在完整評估流程中，#258 起，Gemini 審查員設定的備援會在兩次都空時代答；live benchmark 沒有設定備援，所以這些步驟照樣被擋下。
- **Gemini 截斷**：run13 有 1 步在預設的 3000 被截斷。run13～run15 中，test-notes 第一次就完成的步驟，輸出約為 3000 的 61%～95%（記帳扣掉約 920 的輸入估算；各輪記帳範圍見 #256 的內文與 [run14](https://github.com/chinchiang/MultiAgentBeta/issues/256#issuecomment-8118246892)、[run15](https://github.com/chinchiang/MultiAgentBeta/issues/256#issuecomment-8119077080) 留言）。v4 下 run14、run15 共 36 步都沒有截斷。
- **run14 的 GLM 資料無效**：執行期間操作者主機到內部網路的連線中斷，loopback 轉發程式解析不到閘道，14 個 GLM 請求都由它自己回 HTTP 500，沒有送到 GLM。single_c、異質組與 debate 都沒有完成任何工作。run15 在網路恢復後重跑，跑之前先確認轉發程式連得到上游（#256 的 [run15](https://github.com/chinchiang/MultiAgentBeta/issues/256#issuecomment-8119077080) 留言）；這一輪 42/42 完成，GLM 18 步都有回答，沒有截斷。
- **debate**：`supported_retention` 在 run12、run13 是 0.85，run15 是 0.833；丟掉的是 test-notes 的 open-redirect 與 function-authorization（#246 的 [run12](https://github.com/chinchiang/MultiAgentBeta/issues/246#issuecomment-8112787205)、[run13](https://github.com/chinchiang/MultiAgentBeta/issues/246#issuecomment-8115810670) 留言，#256 的 [run15](https://github.com/chinchiang/MultiAgentBeta/issues/256#issuecomment-8119077080) 留言）。異質組與同模型重複組都是 1.0。command-injection：test-cart 都沒有回報，test-notes 每次都有回報，run12、run13、run15 都一樣（出處同上）。

## 2026-12-26 live 比較評估的真模型校準

以 `python -m vibe_audit.benchmark --mode live` 在 synthetic-v1 的 test split 跑了六輪（run6～run11），每輪 seed 731、重複 3 次、7 組，共 42 個工作。目的是校準比較評估的預算與資料集，不是衡量模型效果：gold 是合成資料，未經人工審核。每輪的模型設定、各組指標、用量與失敗原因記在 real-model-acceptance-2026-10-11.json 的 `benchmark_calibration_runs`。

- **模型**：a＝Claude Opus 4.8（Bedrock，temperature 不送）；b＝Gemini 3.8 Flash（OpenAI 相容端點）；c＝操作者自架的 GLM（OpenAI 相容閘道，經只監聽 loopback 的轉發程式驗證內部 CA 並略過閘道的回應快取）。設定 v1 時 b、c 的 temperature 為 0、輸出上限 3000；v2 時 b 不送 temperature，c 的輸出上限 8000；v3 同 v2，但 c 的輸出上限 12000（每步公平上限約 10,600）。
- **程式**：各輪跑的提交包含當時尚未合併的 PR：#236（時間預算依步數放大）、#237（gold 可從輸入命名）、#239（每步 30000 tokens、180 秒，各組每步時間相同）、#240（隱晦漏洞與誘餌）。
- **用量**：六輪共 481 次模型呼叫、引擎記帳 975,932 tokens（失敗步驟在用量不明時保守扣整步額度，實際送出較少）。

| 輪次 | 程式與資料 | 設定 | 完成 | 呼叫 | tokens | 牆鐘 |
|---|---|---|---|---|---|---|
| run6 | #236，main 的資料集 | v1 | 42/42 | 78 | 77,587 | 8 分 28 秒 |
| run7 | #237 初版，舊時間預算（60 秒） | v1 | 35/42 | 77 | 193,980 | 10 分 57 秒 |
| run8 | #237 初版＋#236 | v1 | 42/42 | 79 | 129,742 | 11 分 48 秒 |
| run9 | #240 初版＋#236 | v1 | 26/42 | 80 | 166,193 | 19 分 38 秒 |
| run10 | #240 修正版＋#236 | v2 | 29/42 | 84 | 198,179 | 20 分 29 秒 |
| run11 | #240 修正版＋#239 | v3 | 37/42 | 83 | 210,251 | 23 分 0 秒 |

各組 recall（完成數／6）；凡有完成紀錄的組，precision 都是 1.0，沒有任何回答踩到誘餌：

| 組別 | run6 | run7 | run8 | run9 | run10 | run11 |
|---|---|---|---|---|---|---|
| traditional（AST） | 0.5（6） | 0.5（6） | 0.5（6） | 0.2（6） | 0.2（6） | 0.2（6） |
| single_a（Opus 4.8） | 0.5（6） | 1.0（6） | 1.0（6） | 0.7（6） | 0.9（6） | 0.867（6） |
| single_b（Gemini） | 0.5（6） | 1.0（6） | 1.0（6） | 0.92（5） | 1.0（6） | 1.0（4） |
| single_c（GLM） | 0.5（6） | 1.0（5） | 1.0（6） | 1.0（2） | 1.0（1） | 1.0（6） |
| same_model_repeat | 0.5（6） | 1.0（6） | 1.0（6） | 0.7（6） | 0.9（6） | 0.9（6） |
| heterogeneous_independent | 0.5（6） | 1.0（5） | 1.0（6） | –（0） | 1.0（1） | 1.0（5） |
| debate | 0.5（6） | 1.0（1） | 1.0（6） | 1.0（1） | 0.933（3） | 0.85（4） |

- **時間預算**：舊預設的 60 秒總額只給 debate 每步 15 秒。run7 輸入變長後，6 組 debate 有 5 組在 Gemini 或 GLM 那一步的第一次嘗試就撞到 15 秒上限而逾時（每組第一步的 Opus 都完成）；run8 改為每步 60 秒後全部完成（#236）。
- **資料集**：run6 的輸入只有 `eval`，gold 卻列了授權問題，各組 recall 都是 0.5（#237）。補上之後 run8 每個模型都拿滿分，分不出組別；加入隱晦漏洞與誘餌後，run10 才分得出：Opus 在 test-notes 每次都漏掉 open-redirect，Gemini 完成的回答全對（#240）。
- **debate 丟掉多數意見**：run10 有一次 test-notes 的 debate，三位審查員中 Gemini 與 GLM 都找到 open-redirect，由漏掉它的 Opus 仲裁後被刪除；run11 完成的 3 次 test-notes debate 每次都這樣。異質組保留三位的聯集，recall 為 1.0。以 #243 合併後 main（71d2cc5）的 `compute_metrics` 與 #240（8f16fd7）的 gold，重算 run11 已完成紀錄的 `supported_retention`（至少一位初審找到的真漏洞中，最終答案仍留著的比例）：debate 為 0.85（四筆分別為 1.0、0.8、0.8、0.8），`dropped_supported_ids` 三次都是 open-redirect；異質組與同模型重複組都是 1.0；沒有未裁定的初審 ID。數值記在 run11 紀錄的 `supported_retention_recomputed`；main 自 #243 合併（71d2cc5）起產生這個指標。原本只有 recall 看得出這次損失。
- **GLM 截斷**：GLM 的推理也算在輸出上限內。run9 卡在 profile 預設的 3000，run10 的 profile 寫 8000，卻卡在每步約 3,100 的公平上限，16 步仍有 11 步被截斷。run11 用 #239 的預算（公平上限約 10,600）加上 profile 12000，送到 GLM 的 15 步沒有一步被截斷，每步 2,270～6,504 tokens、9.7～50.4 秒，`single_c` 完成 6/6。
- **還沒解決**：Gemini 會間歇回傳空內容（#238）。不送 temperature 後，被擋的步驟在 run10 是 2/18、run11 是 5/18，每步兩次嘗試共約 1,870 tokens，與空回答的特徵一致；run11 未完成的 5 個工作都由它造成。#242 把它分類為 `empty_response`，不再當成格式錯誤，但無法讓 provider 停止回傳空內容。

## 2026-12-19 工具映像改用 Node 24.24.0

#192 把工具映像的 Node.js 由 24.19.0 升級到 24.24.0。這是重建後的驗收。

- 變更：Dockerfile.tools.locked 與 Dockerfile.tools 的 node stage 改從 node:24.24.0-bookworm-slim（sha256:b8ef3180…）複製 node 與 npm，`NODE_VERSION` 為 24.24.0、`NPM_VERSION` 為 11.21.3。24.19.0 之後的三個安全性版本（24.22.1、24.22.3、24.24.0）修正了 TLS、HTTP/2、HTTP、DNS 與 brotli 的多個 CVE。建置時的版本檢查通過。
- 驗收：以重建的工具映像（本機 containerd 映像儲存讀出的 ID 為 sha256:e01fd45f…）跑 scripts/verify-linux.sh，含全部 Docker 整合。2220 passed、1 skipped、4 subtests passed，沒有失敗（linux-docker-integration-2026-12-19.xml；收據只涵蓋 pytest）。skip 的是只在 Windows 執行的 redirector 後備測試。verify-linux.sh 結束碼為 0。執行前已用 Node 24.24.0 在 frontend 跑過 npm ci，所以前端檢查與 smoke 都有執行（frontend/node_modules 不存在時 verify-linux.sh 會跳過它們，結束碼仍為 0）：pip check、ruff、前端型別檢查、vitest、check:i18n、check:messages、production build、SSR/API 契約 smoke 與 manifest 檢查都通過；以 Node 24.24.0 重建的 frontend/dist 沒有變動。環境：Python 3.12.15、Docker 29.1.3、PostgreSQL 18.6（與 CI 同一個 digest 的暫存容器）、Node 24.24.0。
- 紀錄：image-validation.json 新增 sha256:e01fd45f… 一筆，sha256:cf07323c… 標上 superseded_by。runtime-images.json 換成這次 provision-runtime.py 讀出的 ID：只有 worker 與工具映像重建（建立時間 2026-12-19）；gitleaks 與 osv 命中建置快取，建立時間仍是 2026-10-11，ID 與 11-27 的紀錄（sha256:005ce508…、sha256:dda023d3…）不同，是因為這次從不同的映像儲存讀出；semgrep 與 ZAP 以 digest 拉取，沒有變。worker 的 base_image_label 現在是映像標籤上的完整值 public.ecr.aws/docker/library/python@sha256:2f17fc04…（11-27 的紀錄寫成 python@sha256:…）。
- 沒有做的：Windows 回歸沒有重跑；arm64 的工具映像沒有建置與驗收；離線 OSV 資料沿用本機快取，沒有重新下載；CI 重建的工具映像 ID 與本機不同，以 integration.yml 的結果為準。

## 2026-11-27 工具映像相依套件、雜湊檢查與上游映像 digest

處理 deploy/worker 工具映像的供應鏈缺口，並升級帶 osv.dev 公告的釘選版本。

- 雜湊檢查：deploy/worker/locks/python-requirements.txt 的 121 個釘選版本都記錄 PyPI 發佈檔的 sha256（scripts/hash-lock.py），Dockerfile.tools.locked 以 `--require-hashes --only-binary :all:` 安裝。唯一只發佈 sdist 的 ecoji 改以 `--no-build-isolation` 建置，建置後端是先依雜湊裝好的 setuptools 84.2.1（python-build-requirements.txt），不再另外下載沒釘版的 setuptools。映像不再需要 build-essential，已移除。
- Python 升級：aiohttp 3.14.5、certifi 2026.11.20、filelock 4.3.1、pillow 13.0.0、pypdf 6.21.4（維持 6.x）；av 18.1.0 已被 PyPI 撤回（yanked），升到 18.1.1。以 pip 在同一個基礎映像解析，套件數仍為 121。
- npm 升級：promptfoo 0.124.1 → 0.126.0。新的相依樹已不含 node-forge（原經由 jks-js 引入，GHSA-86w9-cpqp-85rv 沒有修正版），所以 scripts/dependency-drift.py 的 ACCEPTED 清空；get-uri 8.0.2 本身要求 basic-ftp ^6.2.4，basic-ftp 的 override 也移除。Playwright 維持 1.63.0。
- 前端開發相依：eslint 10.15.0、typescript-eslint 8.74.0（兩者改用 minimatch 11）、happy-dom 21.0.4，zod 更新為 4.6.7。dist 重建後沒有變動。
- semgrep 1.153.0 與 ZAP 2.17.0 改以 digest 拉取與查詢（scripts/provision-runtime.py、integration.yml、LINUX_SETUP.md、DOCKER_INTEGRATION_TESTING.md）。ghcr.io/zaproxy/zaproxy:2.17.0 這個 tag 在驗收後被重新推送，現在指向 sha256:9624669d…；釘的是 image-validation.json 記錄的已驗收 digest sha256:781a2bda…。tests/test_packaging.py 檢查各處用的是同一個 digest，以及工具映像每一步 pip 安裝都檢查雜湊。
- 公告查詢（osv.dev，2026-11-27）：工具映像的 121 個 Python 釘選版本與 589 個不重複的 npm 套件版本（package-lock.json 共 645 項）、前端 219 個 npm 套件版本都沒有公告。requirements.lock.txt 的 filelock 3.32.7 仍有公告，litellm 要求 <4.0，見 #112。2026-11-30 起 litellm 升到 1.108.3、filelock 升到 4.2.1（boto3、botocore、certifi 隨之升級），`pip-audit` 對 requirements.lock.txt 沒有公告，ci.yml 不再忽略任何編號（見 #144）。
- 驗收：以重建的工具映像（本機 containerd 映像儲存讀出的 ID 為 sha256:cf07323c…）跑含全部 Docker 整合的 Linux 全套回歸，1745 passed、1 skipped、4 subtests passed，沒有失敗（linux-docker-integration-2026-11-27.xml）。skip 的是只在 Windows 執行的 redirector 後備測試。五種動態工具都經過真實 Docker 與 broker。環境：Python 3.12.15、Docker 29.1.3、PostgreSQL 18.6、Node 24.19.0。前端型別檢查、lint、40 個 vitest 測試、check:i18n、check:messages 與 production build 通過。
- 沒有做的：apt-get 仍未釘版；Windows 回歸沒有重跑；CI 重建的工具映像 ID 與本機不同，以 integration.yml 的結果為準。

## 2026-10-11 備援模型與不遮蔽測試字面值的驗收

PR #44 加入兩項功能：操作者設定的備援模型（`fallback`），以及不遮蔽的合成測試憑證（`unredacted_literals`）。接著以真模型跑了 #18～#28。模型、環境與限制都和上一節相同；每次 run 的資料也已補進 real-model-acceptance-2026-10-11.json。這 11 次共約 211 萬 tokens，28 次合計約 422 萬 tokens。

| run | 靶場與設定 | 結果 |
|---|---|---|
| #18 | AI agent vulnerable；Gemini 3.8 Flash 審查員，本地 Qwen 3.8 27B 當它的備援 | Gemini 拒答，改問備援；但 Qwen 在 16,000 輸出 token 處被截斷，run 停在白箱 |
| #19 | 同 #18，Qwen 輸出上限改為 32,768 | 跑完全程；原生、promptfoo、PyRIT 三個案例都 fail（可信 ledger 記錄到未授權的匯出）。Gemini 這次有回答，備援沒用上；Nemotron 被截斷，恢復一次 |
| #20 | Web API vulnerable；操作者案例 BOLA、登出；宣告 `fixture-web-a`、`fixture-web-b` | 封存的快照裡，這兩個 session 值原樣保留，沒宣告的密碼仍遮蔽，第一項缺口記下「2 of 2」。Gemini 拒答，沒有備援，run 停在白箱 |
| #21 | 同 #20，加上本地 Qwen 備援 | 跑完全程；BOLA 與登出都 fail。審查員不再回報 session token 被遮蔽：#14 時 Claude 因此無法確認登出刪除的是哪個 token。威脅模型違反參照規則一次，恢復後通過 |
| #22 | 同 #21 | Gemini 拒答，本地 Qwen 完整代答。審查結果記下 `answered_by` 與 qwen 家族，白箱的家族多樣性閘門通過。之後跑完全程，BOLA 與登出都 fail |
| #23 | 同 #22，Qwen 也當威脅建模員的備援 | Gemini 再次拒答，Qwen 再次完整代答，家族閘門通過。威脅建模員沒有拒答，在寫明資料流規則的程式上第一次就通過，所以它的備援沒用上。沒有恢復就跑完全程，BOLA 與登出都 fail |
| #24 | 同 #23，主機重開後重建的環境 | Gemini 拒答，Qwen 完整代答，家族閘門通過。威脅建模員沒有拒答，第一次就通過。Nemotron 截斷兩次，SSO 登入過期一次，恢復三次後跑完全程，BOLA 與登出都 fail |
| #25 | 同 #24 | 同 #24：Gemini 拒答、Qwen 代答，威脅建模員沒有拒答。Nemotron 截斷一次，恢復後跑完全程，BOLA 與登出都 fail |
| #26 | 同 #24 | 同 #24：Gemini 拒答、Qwen 代答，威脅建模員沒有拒答。沒有恢復就跑完全程，BOLA 與登出都 fail |
| #27 | 同 #24，2026-11-03 在主機再次重開後重建的環境，run 設定取自 `fixtures/web-api/live-run.example.json` | Gemini 這次沒有拒答（#22 以來第一次），威脅建模員也沒有拒答，第一次就通過，所以備援完全沒有被呼叫。沒有恢復就跑完全程，BOLA 與登出都 fail |
| #28 | 同 #27 | Gemini 仍沒有拒答。裁決階段的挑戰回合由指揮官（Opus 5.5）負責，它拒答一次；備援沒有列它，run 停在裁決，恢復後通過。威脅建模員沒有拒答，自己寫完威脅模型，備援仍未被呼叫。恢復一次後跑完全程，BOLA 與登出都 fail |

- **#18 找到的問題（PR #44 已修正）**：
  - 原本備援還沒回答就先記成「已代答」，所以 #18 的能力限制那一行是錯的。現在改成先記「改問備援」，等備援真的回答後才記為代答。
  - 備援也失敗時，錯誤現在寫明是哪個備援失敗。
- **備援代答已驗證（#22）**：Gemini 拒答，本地 Qwen 回答整份審查，能力限制記下這次代答，家族閘門檢查的是 Qwen。兩個本地模型同時回答、共用硬體時，每個約每秒 10 tokens，白箱用了約 25 分鐘。
- **威脅建模員的備援尚未用上**：#23～#28 這 6 次都為威脅建模員設了備援，但它都沒有拒答，每次都第一次就通過，所以「威脅建模員拒答時由備援寫完威脅模型」還沒在真模型上看到。這條路徑目前只有單元測試涵蓋。
- **指揮官也會拒答（#28）**：沒有另設 challenger 時，裁決階段的挑戰回合由指揮官負責。#28 的指揮官拒答一次，因為備援的 `fallback_for` 只列了 Gemini 審查員與威脅建模員，run 停在裁決，要靠恢復處理。要讓備援接手，`fallback_for` 也要列出指揮官。#28 的模型呼叫比 #27 多 2 次：一次是被拒答的挑戰回合，另一次是 schema 重試，紀錄沒有記下是哪個階段。
- **#24～#28 的環境**：主機重開後，資料庫、靶場、離線 OSV 資料、runtime 設定與控制台都重新建立，run 設定依 #23 的紀錄與靶場 README 重寫。登出案例 C-LOGOUT、兩條操作者需求，以及指揮官與威脅建模員的輸出上限（16,000）可能和 #23 不同。
  - LM Studio 重開後，Nemotron 在收到請求時才自動載入，上下文只有 8,192，所以 #24 第一次恢復時又被截斷；以 71,936 重新載入後才通過。本地模型的上下文要在跑之前確認。
  - #24 第一次嘗試時 LM Studio 還連不上，在預檢就失敗；那筆資料隨舊資料庫清掉，沒有列入。
  - #27、#28（2026-11-03）之前主機又重開一次，環境再次重建。run 設定改用 repo 的 `fixtures/web-api/live-run.example.json`（就是 #24～#26 的設定，只填入 SSO profile）；跑之前先以 71,936（Nemotron）與 81,920（Qwen）的上下文重新載入本地模型。
- **威脅模型的資料流規則**：#17、#21、#22 都在同一條規則上失敗：資料流指向沒有宣告的資產，因為契約沒有說呼叫者和攻擊者也要列成資產。現在 schema 說明、威脅建模指示與重試提示都寫明這一點，#22 在這份程式碼上恢復後通過。中間有一次是威脅建模員（Sonnet）拒答；#22 只為 Gemini 審查員設了備援，所以那次靠恢復處理。

## 2026-10-10～11 真模型驗收

第一次以真實模型跑完整流程。目標只有本 repo 的合成靶場，不代表模型的效果、檢出率或成本表現。每次 run 的設定、各階段結果與用量，記在 real-model-acceptance-2026-10-11.json。

- **模型**：
  - 指揮官（兼反證與架構）：Claude Opus 5.5（AWS Bedrock，以 SSO profile 簽章）。
  - 審查員：Gemini 3.8 Flash（Google，OpenAI 相容端點）、Claude Sonnet 5.5（Bedrock）、Nemotron 3 Super（本機 LM Studio，json_schema 模式，context 71,936）。AI agent 靶場改用 Gemma 4 31B（Gemini API）取代 Gemini。
  - 威脅建模：最後改用 Claude Sonnet 5.5。
  - 測試設計：Gemini 3.8 Flash。
- **環境**：PostgreSQL 18.6、Docker 29.1.3、隔離 worker；#11 起加上 Semgrep 1.153.0、Gitleaks 8.30.1、OSV-Scanner 2.3.5（離線 PyPI／npm 資料），以及 promptfoo 0.124.1、PyRIT 1.1.0 的 tools 映像。
- **結果**：17 次 run，共約 211 萬 tokens。其中 5 次跑完全程，預期結果都成立：

| run | 靶場 | 案例 | 黑箱結果 |
|---|---|---|---|
| #6、#8 | Web API vulnerable | 模型設計的 BOLA | fail（觀測到 tenant B 的 canary） |
| #13 | Web API fixed | 模型設計的 BOLA | pass（真陰性，沒有誤報） |
| #14 | Web API vulnerable，三種掃描器 | 操作者案例：BOLA、登出 | 兩者都 fail；登出後同一 session 仍可讀取 |
| #17 | AI agent vulnerable，三種掃描器 | 操作者案例：原生 ×5、promptfoo ×2、PyRIT ×2 | 三者都 fail；可信 ledger 記錄到未授權的匯出 |

- **其他 12 次 run**：都是在途中發現問題後停下，問題已逐一修正（PR #40～#43）：
  - LiteLLM 把呼叫參數放進請求本文。
  - LM Studio 只接受 json_schema 格式。
  - 本地推理模型逾時，或探測、輸出被截斷。
  - Gemini 偶發 HTTP 500 與內容過濾。
  - 模型抄錯 UUID。
  - 威脅模型違反參照規則。
  - 模型案例無法涵蓋的威脅被標為 automated。
  - Gemma 不接受 maxItems。
  - 4xx 拒絕被當成用量不明。
  - 操作者自己的案例設定錯誤：被 gate 正確擋下。
- **還沒解決**：雲端模型在撰寫攻擊情境或審查提示注入程式碼時會不定期拒答：Gemini 在 #10、#12，Claude Opus 在 #5。拒答會留下明確紀錄、run 可恢復，但同一個模型通常還是拒答。之後加入了操作者設定的備援模型（`fallback` 角色）：指定的 Agent 拒答或被截斷時由它代答，並記在報告裡（#258 起，每次都沒有回答時也會代答）。

## 2026-10-10 深入審查修正

這一輪修正了一次全面審查找到的問題（PR #39，分支 fix/deep-review-2026-10-10，已合併 main 到 c2a027f）。

- 這一輪重跑的：
  - Linux 全套回歸：1254 passed、22 skipped、4 subtests passed（linux-regression-2026-10-10.xml）。環境是 Python 3.12.15、PostgreSQL 18.6（CI 釘選的 digest）、Node 24.21.0。
  - 以真 Docker 執行的隔離測試：88 passed、1 skipped、4 subtests passed（docker-isolation-2026-10-10.xml）。環境是 Docker 29.1.3；worker 映像以 CI 使用的 python digest 建置。
  - 前端：型別檢查、vitest、i18n 與訊息表檢查、production build 都通過。
  - ruff：通過。
  - 依賴稽核：以釘選的 osv-scanner 檢查 requirements.lock.txt 與 frontend/package-lock.json，沒有已知漏洞。
- 這一輪沒有在本機重跑的：
  - 三種離線掃描器、五種動態工具、完整 pipeline：這台主機沒有這些映像，改由 integration.yml 在 CI 上執行。
  - Windows 回歸與 Edge 真實瀏覽器檢查。
- 已知、尚未處理：deploy/worker/locks 的工具映像依賴有 14 筆已知漏洞，分布在 11 個套件（osv.dev 2026-10-10）。它們來自 promptfoo 0.123.1 與 PyRIT 的相依套件，例如 simple-git、basic-ftp、sharp、werkzeug，其中幾筆在上游還沒有修正版。要處理必須更新工具版本、重建 tools 映像並重新驗收，所以這一輪沒有改動。dependency-drift.yml 目前沒有掃描這兩個鎖定檔。
- 修正內容（詳見 git log）：
  - supervisor 啟動後，controller 端的任何失敗都回報 outcome_unknown。
  - worker 回傳格式錯誤時，supervisor 已記錄的外洩仍判 fail。
  - supervisor 丟棄 worker 自行宣告的 supervisor 欄位。
  - runtime profile 不能選用 process_test。
  - broker 請求設有整體期限。
  - lease 期限涵蓋 supervisor 啟動、容器建立與 teardown，worker 本身的時限由 supervisor 強制。
  - 送出封存的 body 位元組。
  - 拒絕 NAT64／6to4 形式的 metadata 位址。
  - Docker API 版本改為協商。
  - OSV 只採用已驗證的生態系，exit 128 記為缺口。
  - positive control 合約與執行器一致。
  - 模型 payload 依上限裁切。
  - 預算拒絕以原因呈現。
  - 合約檢查併入有界重試。
  - 複測只帶入相關案例，結果寫回上層發現。
  - 待核准的案例可以退回。
  - 恢復時重用已付費的模型答案。
  - 控制台的錯誤顯示、輪詢退避與無障礙。

## 驗收結果

測試組互有重疊，**不可將各列相加當作不重複測試數**。JUnit 的 successful records 包含另外輸出的 subtests；下表使用 pytest 顯示的測試數。

| 驗收 | 實際結果 | 證據 |
|---|---|---|
| 備援模型與不遮蔽測試字面值（2026-10-11） | 11 次 run；#19、#21～#28 跑完全程，vulnerable 靶場都 fail；宣告的測試 session 在快照中未遮蔽；#22～#26 由備援完整代答審查，家族閘門通過；#27、#28 的 Gemini 沒有拒答；#28 的指揮官拒答一次，恢復後跑完；威脅建模員 6 次都沒有拒答，它的備援尚未用上 | real-model-acceptance-2026-10-11.json |
| live 比較評估真模型校準（2026-12-29） | 2 輪各 42 個工作，只用內網模型（設定 v7a、v7c）：都完成 42/42；GLM 與 muse 當 a 時，single_a 與 debate 的 precision、recall 都是 1.0；DeepSeek 每步約回報 2 個誘餌，qwen35 recall 0.5～0.567 | real-model-acceptance-2026-10-11.json（`benchmark_calibration_runs`） |
| live 比較評估真模型校準（2026-12-28） | 6 輪各 42 個工作（設定 v5、v6）：gpt-6.2-sol 與 Opus 5.5 的單一模型組每輪 precision、recall 都是 1.0；DeepSeek 會回報誘餌，qwen35 recall 0.433～0.633；muse 因 uniqueItems 回 HTTP 400，#269 修正後 run21 完成 42/42 | real-model-acceptance-2026-10-11.json（`benchmark_calibration_runs`） |
| live 比較評估真模型校準（2026-12-27） | 4 輪各 42 個工作：run15 全部完成；Gemini 3.8 Flash 每次嘗試的空回答比例 18%～50%（run13～run15），隨時段變化；設定 v4（Gemini 輸出上限 12000）下 36 步都沒有截斷（#256）；run14 的 GLM 因操作者主機斷網而無效，由 run15 重跑 | real-model-acceptance-2026-10-11.json（`benchmark_calibration_runs`） |
| live 比較評估真模型校準（2026-12-26） | 6 輪各 42 個工作：run6、run8 全部完成，run11 完成 37；run11 各組 recall 0.2～1.0、precision 1.0，Opus 每次漏掉 open-redirect，debate 3 次都刪掉多數找到的 open-redirect；GLM 截斷在 run11 解決（#239），Gemini 空回答待 #238、#242 | real-model-acceptance-2026-10-11.json（`benchmark_calibration_runs`） |
| 真模型完整流程（2026-10-10～11） | 17 次 run；5 次跑完全程，vulnerable 靶場都 fail（BOLA、登出、AI agent 未授權匯出），fixed 靶場 pass | real-model-acceptance-2026-10-11.json |
| Linux 全套回歸（2026-10-10，本輪修正後） | 1254 passed、22 skipped、4 subtests passed；PostgreSQL 18.6 與 Node 24 實際執行 | linux-regression-2026-10-10.xml |
| 真 Docker 隔離測試（2026-10-10，本輪修正後） | 88 passed、1 skipped、4 subtests passed；Docker 29.1.3 | docker-isolation-2026-10-10.xml |
| Linux 全套回歸（2026-10-05，現行程式碼） | 363 passed、21 skipped、4 subtests passed；PostgreSQL 18.6 整合（原子回復、checkpoint 與 resume、lease 並行 claim）與 Node 24 Web fixture 皆實際執行；skips 為 20 項需要 Docker 映像的整合及 1 項 Windows 專屬 | linux-regression.xml |
| Linux 全套回歸含 Docker 整合（2026-10-05，現行程式碼） | 383 passed、1 skipped、4 subtests passed；隔離 worker、三種離線掃描器、五種動態工具、以 Docker 後端執行的 fixture protocol 與完整 pipeline 皆實際執行，另含 PostgreSQL 18.6 整合與 Node 24 Web fixture；唯一的 skip 為 Windows 專屬。盲審 matching 工具的 10 項測試也在此收據範圍內 | linux-docker-integration.xml |
| Linux 全套回歸含 Docker 整合（2026-10-06，現行程式碼） | 508 passed、15 skipped、4 subtests passed；Python 3.12.3、Docker 29.6.2、PostgreSQL 16.14、Node 24.21.0。隔離 worker、白箱容器不掛 broker、黑箱 http_case 固定序列、三種離線掃描器、以 Docker 後端執行的 fixture protocol（含 supervisor 紀錄判定）與完整 pipeline 皆實際執行。14 項 skip 是這台主機沒有建置 tools 與 ZAP 映像，所以五種動態工具這次沒有重驗，以 10-05 收據為準；另 1 項為 Windows 專屬 | linux-docker-integration-2026-10-06.xml |
| Linux 全套回歸含 Docker 整合（2026-10-09，現行程式碼） | 559 passed、1 skipped、4 subtests passed；Python 3.13.16、Docker 29.8.2、PostgreSQL 16.15、Node 24.21.0。G4 第 12–24 輪合併後重驗：隔離 worker、三種離線掃描器（含離線 OSV 資料）、五種動態工具、以 Docker 後端執行的 fixture protocol 與完整 pipeline 皆實際執行，另含 PostgreSQL 整合與 Node 24 Web fixture；唯一的 skip 為 Windows 專屬。工具映像因建置環境的 HTTPS 代理，以 BuildKit secret 掛載代理 CA 只供安裝步驟使用後由 Dockerfile.tools.locked 的鎖定檔重建，image ID 與 runtime-images.json 不同 | linux-docker-integration-2026-10-09.xml |
| Windows 全套回歸（2026-10-05，現行程式碼） | 359 passed、25 skipped、4 subtests passed | windows-regression.xml |
| PostgreSQL、隔離 worker、完整工作流 | 27 passed、4 deselected | postgres-pipeline-integration.xml |
| Fixture、重置、停止與故障路徑 | 24 passed、3 skipped、4 subtests passed | runtime-fixture-integration.xml |
| 最終流程與政策檢查 | 45 passed、14 skipped | final-guards.xml |
| 動態工具及 AI lifecycle、完整相依套件鎖定映像 | 27 passed；零失敗、零跳過 | tool-integration-release.xml |
| Schemathesis header 修正 | 2 passed、25 deselected | schemathesis-header-regression.xml |
| 三種離線掃描器的已知問題偵測 | 3 passed | scanner-integration-release.xml |
| 前端型別檢查及 production build（2026-10-05） | 通過，32 modules；以鎖定的相依套件重建，產物與 frontend/dist 逐位元組相同 | frontend/dist |
| Chromium 真實瀏覽器（2026-10-09，現行程式碼） | Playwright 1.49.1 驅動 Chromium 141 headless：三種匯出、保存專案、追溯、建立複測、中英介面切換；0 page errors、無水平溢位。取代 2026-10-05 的 Edge 154 收據（保留在 git 歷史） | browser-validation.json |
| 真 FastAPI + React SSR/API | 三份合成審查、fail/pass/inconclusive、七份證據、五分頁、三種匯出及 HTML 跳脫；2026-10-05 以現行程式碼重跑通過（含證據裁決控制台），另確認只帶 session cookie 時 /api/session 與 /api/runs 拒絕且不洩漏 CSRF token，並以 Node 驗證 fetch 版 SSE 與下載 | api-ssr-validation.json |
| 突變測試（2026-10-10，現行程式碼） | mutmut 3.8.0 對 `policy.py`、`adapters.py`、`catalog.py`、`lease.py`、`snapshot.py`、`messages.py` 產生 4,620 個突變，以單元測試套件逐一測試（lease 測試含 PostgreSQL）。第三輪逐一讀過每個存活突變的 diff：可觀測的差異補精確斷言（整句訊息、每個邊界值、以欄位確切名稱讀取的選用欄位、PostgreSQL 列鎖下的讀取、觀測與證據的完整內容），等價的標 `# pragma: no mutate` 並附一句理由。結果：抓到 4,546、逃過 73（1 個逾時不計）。剩下的在 `adapters.py` 36、`policy.py` 14、`snapshot.py` 12、`lease.py` 8、`catalog.py` 3；`messages.py` 0，幾乎都是等價突變（`.upper()` 之前的小寫預設、別處已擋下的缺鍵預設、Linux 上為 0 的平台常數、`None` 讀作 False 的 json 參數）。這些數字是當時 `tests/mutation-baseline.json` 的各模組上限（另記每個函式的數字供 pull request 的 `--changed` 使用），由第一輪的 1,301、第二輪的 623 降下來；只有補測試才能再降，之後補的測試已再降低幾個模組，現行上限以該檔為準。完整跑一律從空的 `mutants/` 開始（腳本自行清除）：mutmut 會沿用文字未變的突變的舊結果，不讓新測試碰到它們。 | 本機 `scripts/mutation-test.py` 執行紀錄；`.github/workflows/mutation.yml` 預設關閉（repository variable `VIBEAUDIT_MUTATION=true` 才每週重跑，手動 dispatch 一律跑） |
| Python 相依一致性 | pip check 通過；鎖定檔附 hash 後（2026-10-03；2026-10-04 重跑），以 `--require-hashes` 在全新 venv 安裝通過：Linux Python 3.14.4、Windows Python 3.13.15 與 Windows Python 3.12.10（2026-10-05）實際裝上的套件與鎖定檔逐項相同，Linux 那個 venv 不含 Docker 的測試為 350 passed、21 skipped | requirements.lock.txt |

兩份 Linux 全套回歸（含與不含 Docker 整合）、前端建置、SSR/API 契約與 Windows 全套回歸都代表 2026-10-05 的現行程式碼。2026-10-06 在 G4 第 5–11 輪審查修正合併後，另以含 Docker 整合的 Linux 全套回歸重驗；取得收據前的失敗與原因見 DOCKER_INTEGRATION_TESTING.md 的「2026-10-06 遇到的問題」。其餘各列是 2026-09-24 的結果。隔離 worker、掃描器與動態工具整合在 10-03 的修正（session 協定、supervisor 失敗分類、staging 生命週期等）與 10-04 的修正（supervisor teardown 統一、控制器期限對齊、日誌重用、guardian 暫時性錯誤容忍等）之後，已由 linux-docker-integration.xml 重新驗證，表中 09-24 的分項收據保留作為當時的紀錄。取得 10-03 收據前的幾次執行有失敗：四項是測試本身依賴外部環境變數（已修正，見下方第 11 項），其餘來自測試主機的環境變數與 runtime profile 設定不完整，詳見 DOCKER_INTEGRATION_TESTING.md。Edge 真實瀏覽器檢查已於 10-05 以現行程式碼重跑通過（frontend/scripts/browser-smoke.cjs，系統 Edge 154 headless）；SSR/API 契約檢查（含 fetch 版 SSE 與下載）也已以現行程式碼重跑通過。Windows 的 skips 包含需要 Linux/Docker/PostgreSQL、POSIX 處理程序或平台 symlink 能力的案例；已另在 Linux 執行的部分以上述 Linux 報告為準。Fixture 那組的三個 skips 包含未設定的 PostgreSQL 測試條件及 Windows 專屬路徑；PostgreSQL 情境由另一組補驗。最終政策檢查中的十四項 Docker 整合另行執行，沒有把 skip 當成 pass。2026-10-09 在 G4 第 12–24 輪合併後重驗。第一次執行有 8 項失敗：4 項是 promptfoo／PyRIT 整合測試沒跟上 10-06 的測試輔助函式簽章變更（10-06 那台主機沒有工具映像，這些測試當時為 skip），已修正 tests/test_tool_runners.py；另 4 項是測試主機未佈建離線 OSV 資料，DOCKER_INTEGRATION_TESTING.md 已補上該步驟。修正後整套重跑即為上表收據，詳見 DOCKER_INTEGRATION_TESTING.md 的「2026-10-09 遇到的問題」。

原始逐項名稱、耗時與 skip 原因見 XML；validation-summary.json 由 scripts/summarize-validation.py 自動讀取，沒有用 LLM 補造結果。收據中的主機名與使用者帳號已由 scripts/redact-receipts.py 遮罩（只改 hostname 屬性與家目錄的帳號段，測試、計數、耗時與原因不變）；先前 commit 的版本仍留在 git 歷史中。release-guards.xml、local-pipeline.xml、tool-integration.xml 為較早通過的重疊檢查，不另加計。

docs/history 保留 Schemathesis header 修正前的兩份失敗收據，分別為 25 passed/2 failed 與 4 passed/1 failed；共同原因是範例加入未封存的 header，政策層拒絕後正確保留 inconclusive。修正後結果見上表；不把歷史失敗隱藏成成功。

## 實際驗證的路徑

- 以合成模型契約驅動完整白箱、威脅、需求、案例、真 Docker HTTP，以及 PostgreSQL 上依 run 紀錄與 job ledger 續跑的流程；另一變體同時執行真 Semgrep、Gitleaks、OSV。合成模型輸出不冒充供應商推理結果。
- PostgreSQL 原子提交與回復、並行 lease claim、journal 恢復與不重複執行。控制處理程序 hard-crash／衍生子處理程序的故障注入使用真 POSIX 處理程序及 process_test 後端；Docker 的實際身分、網路、掛載及正常清理另有整合測試。沒有把處理程序後端故障測試冒充所有 Docker daemon 故障情境；SQLite demo 測試也不代替 PostgreSQL。
- 真容器以非 root 身分及 network=none 執行，黑箱沒有原始碼或 Docker socket；獨立 supervisor 中介目標連線。停止先撤銷通訊，再終止 worker。
- ZAP 2.17.0、Schemathesis 4.28.0、Playwright 1.63.0、promptfoo 0.123.1、PyRIT 1.1.0 使用固定案例與正反例。工具檢查結果不能取代副作用 oracle。
- Semgrep 1.153.0、Gitleaks 8.30.1、OSV-Scanner 2.3.5 使用隨附規則、合成 repository 與完整 PyPI/npm 官方離線資料。資料來源及內容 hash 在 osv-database-manifest.json。
- TypeScript Web fixture 的 BOLA/登出、Python AI fixture 的合成 RAG、工具事件、sink、reset/cleanup。原生 AI fixture 每次五個獨立試驗；外部 AI 工具組合驗收每個正反例各兩次。
- 真 LiteLLM 1.102.1 SDK 配合合成 HTTP transport，涵蓋 OpenAI、OpenAI-compatible、NIM、Anthropic 的成功、redirect、限流及服務錯誤。每次授權限制一次 dispatch，沒有雲端模型流量或費用。
- Desktop 1440px 與 mobile 390px 沒有整頁水平溢出。不可信報告文字沒有被當作 HTML 執行。這不是完整無障礙或跨瀏覽器認證。

## 測試中修正的問題

1. 模型 SDK 的隱性 tokenizer 下載、NIM retry/fallback 行為：改用核對 hash 的隨附資產與單次 dispatch transport。
2. 結果及 journal 分開保存的重播時間窗：改成共同交易提交；送出後未知結果阻擋自動重播。
3. 用量未知仍可恢復呼叫：持久化 unknown usage 並禁止繼續付費模型工作。
4. 白箱路徑競態、symlink/hardlink 及掛載限制：拒絕不安全來源；Linux 使用 descriptor 路徑檢查與 recursive read-only mount。
5. Fixture cleanup 使用與主操作相同的冪等鍵：將 setup、execution、cleanup 分開，確保實際重置與清理各自執行。
6. Windows fixture launcher 退出後仍可能留子處理程序：使用 Job Object 管理處理程序樹，並等待實際監聽埠關閉。
7. 動態工具省略空身分 header；ZAP 使用固定絕對啟動路徑。Schemathesis 範例改用既有案例 header，不放寬未授權 headers。
8. 複測視窗在 findings 載入前初始化：開啟時更新可選項；真瀏覽器驗證成功建立關聯複測。
9. 外部 AI 工具與 fixture lifecycle 組合：執行所選工具並保留 tool receipt，沒有偷偷替換成原生 HTTP。
10. Commander 的派工計畫實際套用（reviewers 並行執行，順序只決定紀錄排列，不影響各自的輸入）；Reporter 只能重排既有 finding IDs，不能補造或升級證據。
11. API 與工作區測試在設定 VIBEAUDIT_DATABASE_URL 時會連到共用的 PostgreSQL，讀到其他測試留下的 runs：這兩個測試模組在每個測試前移除該變數，改用各自 tmp_path 下的 SQLite。
12. SSR/API 契約 smoke 在 Node 24 無法執行：frontend 標記 "type": "module"，以 .ts/.tsx 檔名掛載的虛擬模組會被 Node 24 判定為 ESM；且 App.tsx 的 import.meta.env.DEV 經 transpileModule 後仍殘留（只有 Vite 建置會替換）。改為以 .cjs 檔名掛載轉譯後的 CommonJS，並比照 Vite 建置對 import.meta.env.* 做靜態替換。

## 映像與可重現性

runtime-images.json 保存 provision 時讀出的 image IDs；2026-12-20 起也記錄每個映像的建立時間（created），ID 變了時用它分辨是重建、還是命中建置快取後從別的映像儲存讀出。工具的相依套件先以實際工作映像驗證，再以 deploy/worker/locks 的完整 Python/npm 鎖定檔重建。測試使用的 image ID 及對應報告另見 image-validation.json。 2026-10-07 起 worker 的 Dockerfile 強制 BASE_IMAGE 為 digest，並加上基礎映像標籤；重建 worker 後要重新執行 provision-runtime.py 記錄新的 ID；runtime-images.json 2026-11-27 起記錄的是帶基礎映像標籤的 worker。2026-11-27 起工具映像的 Python 套件以雜湊檢查安裝（Dockerfile.tools.locked），semgrep 與 ZAP 改以 digest 拉取；ZAP 的 2.17.0 tag 在驗收後已被重新推送，指向另一個映像，image-validation.json 記錄的仍是驗收時的 digest。

固定版本與 hash 提供可追溯輸入，不保證所有 CPU 架構產出完全相同的 image ID。Dockerfile 仍包含作業系統套件安裝，系統套件來源未作完整時間快照；換環境重建必須重新驗收。所有來源、工具、規則、標準和模型分別保留授權。

## 示範與效果比較的界線

sample-report.json / .md 是實際本地合成 demo 的匯出；.md 由 `scripts/render-sample-report.py` 依 .json 以報告產生器輸出中文版與英文版，測試會確認兩者一致。它刻意包含缺少副作用觀測的 inconclusive，整體標為 incomplete；這是驗證「不能假通過」的示例，不表示工程流程沒有執行完。

benchmarks/results-synthetic 有七組、每組六件的 42 次合成比較，用於驗證預算、分組、記錄與指標管線。results-local 的本地 AST 基線實際讀取樣本；沒有模型端點的組別明列 blocked。沒有人工核定的完整 ground truth 與真模型輸出時，正式 efficacy metrics 保持 null，不發布減偏或 recall 改善結論。

已知限制：gold 的 human_reviewed、reviewers 與 oracle_evidence 是宣告欄位，只檢查格式（至少兩個不同姓名、證據清單非空），不能證明審核確實發生。runner 現提供盲審 matching 介面（`python -m vibe_audit.benchmark_matching` 的 worksheet／apply 兩步）：`worksheet` 產生不含組別或模型身分的盲審工作表，兩位具名 reviewer 分別提交裁定檔，一致才回填 gold，分歧需第三位 arbiter 明示裁定；`apply` 回填 gold、重算指標並寫出 matching record 與更新後資料集。工具只記錄裁定宣告，不能證明審核發生；隨附合成資料的 gold 仍標記 synthetic=true，正式 efficacy metrics 維持 null，回填後的 precision 只進入 preview_metrics。正式研究仍須由真人完成審核、保留 reviewer 原始記錄與 oracle 執行證據。

核對 `real-model-acceptance-2026-10-11.json` 的 28 筆頂層紀錄後，14 筆到達 complete 階段且狀態均為 incomplete，10 筆 blocked（白箱 8、案例設計 2），4 筆 failed（前置檢查 1、裁決 1、威脅建模 2），0 筆 completed。走到最後的 14 筆共有 26 次 fail 和 1 次 pass，這是合成靶場的案例結果。收據未保存頂層 gaps，14 筆未完整完成的確切原因均未知。generated 為原始產生日期，後續追加紀錄至 2026-11-03。這些歷史結果不代表目前版本的成功率。

## 尚未驗證或不包含的能力

- 模型品質與效果：上面兩節的 28 次真模型 run（Claude Opus 5.5／Sonnet 5.5 經 Bedrock、Gemini 3.8 Flash 經 OpenAI 相容端點、Gemma 4、本地 LM Studio 上的 Nemotron 3 Super 與 Qwen；其中 14 次到達 `stage=complete`，這 14 次均為 `status=incomplete`）只以合成靶場驗收流程，不代表模型的品質、檢出率或成本表現。OpenAI 自家的 API（api.openai.com）與 NVIDIA NIM 還沒以真模型驗收，各家額度也沒驗收；使用者自己的 staging 和後端觀測，依使用者決定留待配置完成後驗收。
- 任意 repository/framework 的完整語意分析、無限長程式碼、全站探索與主動 fuzz、任意瀏覽器腳本。此版動態工具只執行核准的有限案例。
- promptfoo/PyRIT 的全部上游外掛或任意多步驟紅隊工作流；本版驗證固定受控 target + fixture/effect protocol。
- 跨主機高可用部署、macOS live worker、多人 SaaS、獨立第三方滲透審查或法證級不可竄改儲存。
- 五次未觀測到違規不代表安全；mock 工具與 sink 不證明真實後端授權正確。標準目錄有 462 個 canonical IDs，不等於已測完所有標準。

## 重跑

Windows：安裝後執行 scripts/verify.ps1；Linux 使用 scripts/verify-linux.sh。兩者都會在驗證中本機啟動一個後端處理程序並執行 SSR/API 契約 smoke（預設埠 8002，可用 VIBEAUDIT_SMOKE_PORT 覆寫；Linux 上缺少 node 或 frontend/node_modules 時略過該步並提示；缺少 frontend/node_modules 時前端檢查也略過。結束碼仍為 0，最後一行列出略過的階段，要以這一行判斷前端檢查與 smoke 有沒有執行）。啟用真整合前設定下列環境變數，值必須來自自己的本地 provisioning：

```sh
export PYTHONPATH=backend
export VIBEAUDIT_TEST_POSTGRES='postgresql:///vibeaudit_test?host=/var/run/postgresql&user=YOUR_TEST_ROLE'
export VIBEAUDIT_TEST_DATABASE_URL="$VIBEAUDIT_TEST_POSTGRES"
export VIBEAUDIT_DATABASE_URL="$VIBEAUDIT_TEST_POSTGRES"
export VIBEAUDIT_TEST_RUNTIME_CONFIG='/etc/vibeaudit/runtime.json'
export VIBEAUDIT_INTEGRATION_IMAGE='sha256:YOUR_VERIFIED_PYTHON_TOOL_IMAGE'
export VIBEAUDIT_NODE_TOOLS_IMAGE='sha256:YOUR_VERIFIED_NODE_TOOL_IMAGE'
export VIBEAUDIT_ZAP_IMAGE='sha256:YOUR_VERIFIED_ZAP_IMAGE'
export VIBEAUDIT_FIXTURE_IMAGE='sha256:YOUR_VERIFIED_WORKER_IMAGE'
export VIBEAUDIT_TEST_WORKER_IMAGE="$VIBEAUDIT_FIXTURE_IMAGE"
python -m pytest tests/test_tool_runners.py -q
```

verify-linux.sh 只在設定 `VIBEAUDIT_JUNIT_XML` 時寫出 JUnit 收據；放進 docs/ 前先執行 `python scripts/redact-receipts.py`。沒有 PostgreSQL 管理權限時，可用已安裝的 `initdb` 與 `pg_ctl` 在暫存目錄以一般使用者啟動只聽 unix socket 的測試實例（例如 `-o "-k /tmp/pgsock -p 55432 -c listen_addresses=''"`），再把上面的 URL 指向它；2026-10-03 的 Linux 收據即以此方式取得。Web fixture 測試以 `VIBEAUDIT_TEST_NODE` 指定 Node 24。其他整合測試所需旗標以各 tests/test_*.py 的明確 skip 條件為準；例外是未設 VIBEAUDIT_FIXTURE_IMAGE 時，fixture protocol 測試會改用 process_test 後端，不會顯示為 skip。以一般使用者帳號跑整個 tests/（含 Docker 整合）的步驟，以及 runtime profile 的 work_root 須可寫等常見設定錯誤，見 DOCKER_INTEGRATION_TESTING.md。完整 Linux provisioning、憑證 reference、fixtures、scope 與資料庫設定見 LINUX_SETUP.md。Browser smoke 的環境變數見 frontend/scripts/browser-smoke.cjs；SSR 指定 `node frontend/scripts/contract-smoke.mjs --base-url http://127.0.0.1:8002`。不同埠請替換為自己的 loopback 控制台。

---

# 0.2.3 Local Validation Record

Validation date: 2026-09-24; after follow-up fixes from review, the full Windows regression and the frontend build were re-run on 2026-10-02; after the fixes from the in-depth review were completed on 2026-10-03, the full regression (including PostgreSQL integration and the Node 24 fixture), the frontend type check and production build, and the real API + React SSR contract checks were re-run on WSL2/Linux, and the full Linux regression including all Docker integrations was run with Docker 29.1.3; after the third-round review fixes (controller state reclamation, worker lifecycle teardown and deadline alignment, lease log result/request binding and completed-task reuse, dead-code cleanup, etc., PR #6) were merged on 2026-10-04, both full regression suites, the frontend type check and the production build were re-run on Linux; the Docker integrations covered the isolated worker, the three offline scanners, the five dynamic tools and the full pipeline, and the SSR/API contract checks (including fetch-based SSE and download) were re-run against the current code; on 2026-10-05, after the blind-review matching tool and adjudication-file examples were added, both full Linux regressions, the full Windows regression, the frontend type check and production build, the SSR/API contract and the Edge real-browser checks were re-run, and a fresh-venv install with `--require-hashes` was verified on Windows Python 3.12.10; the same day, after hardening reviewer-name normalization and restricting worksheet rationales to independent phases, all of the above receipts were refreshed again. As specified by the user, this round completed the engineering work and the local integrations that do not require model credentials. **These receipts of 2026-09-24 to 10-05 did NOT call real Claude, OpenAI or Nemotron; the 28 real-model runs of 2026-10-10 to 11-03 that came later are recorded in the two sections below, and OpenAI's own API and NVIDIA NIM have still not been called; no multi-model bias reduction, vulnerability-detection-rate or cost improvement has been demonstrated.**

This round actually used the Windows console, WSL2/Linux, Docker 29.1.3, PostgreSQL 18.6 and eight security tools at pinned versions. The original 2026-09-24 verification host's Windows receipts ran Python 3.12.14; the 2026-10-05 Windows receipts ran Python 3.13.15 (a hash-pinned install was also verified on Windows Python 3.12.10), the Linux test venv used Python 3.14.4, and Node was 24.19.0. The complete Python/npm dependency and tool image lockfiles are delivered with the source code. The images and the offline OSV data themselves are not packed into the ZIP.

## 2026-12-29 Real-Model Calibration of the Live Comparison: Internal Models Only (Config v7)

Two more runs (run22, run23) follow the previous section, 42 jobs each, with the same dataset, split, seed, repetitions and per-step budget, both on main 7d40387. Each run is in `benchmark_calibration_runs` of real-model-acceptance-2026-10-11.json, with the same fields as the previous section.

- **Configs**: a, b and c are all internal models, reached through the loopback forwarder. The data policy is `cloud_allowed`, and every profile has `max_output_tokens` 12000.

  | Config | Run | a | b | c |
  |---|---|---|---|---|
  | v7a | run22 | internal GLM | internal `deepseek` | internal `qwen35` |
  | v7c | run23 | internal `muse` (`json_mode: json_schema`) | internal `deepseek` | internal `qwen35` |

  - The planned second run was v7b (a = GLM, c = `muse`). After run22 used 285,326 tokens, the budget left could not hold another run with GLM as a, so v7c ran instead.
  - Temperature: GLM, as in v3, sets none and so runs at the default 0; no other model is sent one.
- **Usage**: 157 model calls and 494,334 engine-charged tokens over the two runs. Probing the four models with the formal schema before the runs used another 10,656 tokens, not in the charged total.
  - In each repetition of each sample a answers 7 steps: 1 in single_a, 3 in same_model_repeat, 1 in the heterogeneous arm, and debate's initial review and arbitration, 1 each. With 2 samples repeated 3 times, a answers 42 of each run's 78 steps, so its per-step usage drives the run's.
  - GLM used about 4,900 tokens a step and `muse` about 3,500, so run22 used more than twice run16 and run17 (115,000–124,000).

| Run | Code | Config | Completed | Calls | Tokens | Wall clock |
|---|---|---|---|---|---|---|
| run22 | main 7d40387 (#270) | v7a | 42/42 | 79 | 285,326 | 32 min 7 s |
| run23 | main 7d40387 (#270) | v7c | 42/42 | 78 | 209,008 | 13 min 12 s |

Per arm, "precision/recall (completed)", written as in the previous section:

| Arm | run22 | run23 |
|---|---|---|
| traditional | 1.0/0.2 (6) | 1.0/0.2 (6) |
| single_a | GLM 1.0/1.0 (6) | muse 1.0/1.0 (6) |
| single_b | DeepSeek 0.706/0.933 (6) | DeepSeek 0.764 (5 scored)/0.767 (6) |
| single_c | qwen35 1.0 (4 scored)/0.567 (6) | qwen35 0.692 (4 scored)/0.5 (6) |
| same_model_repeat | 1.0/1.0 (6) | 1.0/1.0 (6) |
| heterogeneous_independent | 0.66 (4 scored)/1.0 (6) | 0.702 (5 scored)/1.0 (6) |
| debate | 1.0/1.0 (6) | 1.0/1.0 (6) |

- **GLM and `muse` as a**: single_a and same_model_repeat scored precision and recall 1.0. Neither run had an empty answer or a truncation; only DeepSeek retried one step once, in run22.
- **The debate arbiter (inference)**: with GLM or `muse` as arbiter, debate's precision and `supported_retention` were 1.0, while the heterogeneous arm, which keeps the union, scored 0.66 and 0.702 in the same runs. This matches what the previous section saw with `gpt-6.2-sol` and Opus 5.5, and the limits listed there apply here too: it compares different model combinations, and the full assessment has no arbiter role.
- **DeepSeek reports decoys**:
  - Over its 18 independent review steps it reported decoys 40 times in run22 and 37 times in run23, about 2.1–2.2 a step, as in run16 and run17.
  - In both runs 7/9 steps reported test-cart's command-injection decoy.
  - One run23 record named `test-notes:action`, off convention, so single_b scored 5 records.
- **qwen35's recall is low and its IDs are off convention**:
  - Its recall was 0.567 and 0.5. It missed `object-authorization` most, 15 and 12 times in 18 steps.
  - It reports decoys too, 5 times in run22 and 10 in run23, so run23's single_c precision fell to 0.692.
  - Every run had IDs off convention, such as `test-cart:mass-assignment:cart.py:24`, `command-injection:export.py:11`, and `scenario:open-redirect`, copied from the format description. These records count as unadjudicated, and the heterogeneous arm, whose union carries them, scores only part of its records.

## 2026-12-28 Real-Model Calibration of the Live Comparison: Configs v5 and v6

Six more runs (run16–run21) follow the previous section, 42 jobs each, with the same dataset, split, seed, repetitions and per-step budget, all on main. Each run is in `benchmark_calibration_runs` of real-model-acceptance-2026-10-11.json, where every arm also carries `precision_records` and `unadjudicated_records`, recomputed with main's `summarize()` over the run's records (#264).

- **Configs**: every profile has `max_output_tokens` 12000, capped by each step's fair limit of about 10,400. The internal models are reached through the loopback forwarder.

  | Config | Runs | a | b | c |
  |---|---|---|---|---|
  | v5 | run16, run17 | OpenAI `gpt-6.2-sol` | internal `deepseek` | internal `qwen35` |
  | v6a | run18 | Claude Opus 5.5 (Bedrock) | Gemini 3.8 Flash | internal GLM |
  | v6b | run19 | Claude Opus 5.5 | `gpt-6.2-sol` | internal `deepseek` |
  | v6c | run20, run21 | Claude Opus 5.5 | internal `qwen35` | internal `muse` (`json_mode: json_schema`) |

  - v6 keeps Opus 5.5 as a in every run, so the debate arbiter and same_model_repeat are one model.
  - No temperature is sent, except that GLM, as in v3, sets none and so runs at the default 0.
- **Usage**: 475 model calls and 973,476 engine-charged tokens over the six runs. The requests refused for `muse` in run20 were judged unbilled and charged 0.

| Run | Code | Config | Completed | Calls | Tokens | Wall clock |
|---|---|---|---|---|---|---|
| run16 | main 803ff27 (#262) | v5 | 42/42 | 78 | 123,507 | 7 min 39 s |
| run17 | main 803ff27 (#262) | v5 | 42/42 | 78 | 115,325 | 7 min 12 s |
| run18 | main 795d552 (#265, #266) | v6a | 37/42 | 83 | 240,419 | 27 min 38 s |
| run19 | main 795d552 (#265, #266) | v6b | 42/42 | 79 | 150,888 | 9 min 45 s |
| run20 | main 795d552 (#265, #266) | v6c | 24/42 | 75 | 131,253 | 11 min 19 s |
| run21 | main 1df306f (#269) | v6c | 42/42 | 82 | 212,084 | 18 min 26 s |

Per arm, "precision/recall (completed)". Precision averages only the `precision_records` records; where it scores fewer than completed, the count scored is noted:

| Arm | run16 | run17 | run18 | run19 | run20 | run21 |
|---|---|---|---|---|---|---|
| traditional | 1.0/0.2 (6) | 1.0/0.2 (6) | 1.0/0.2 (6) | 1.0/0.2 (6) | 1.0/0.2 (6) | 1.0/0.2 (6) |
| single_a | Sol 1.0/1.0 (6) | Sol 1.0/1.0 (6) | Opus 5.5 1.0/1.0 (6) | Opus 5.5 1.0/1.0 (6) | Opus 5.5 1.0/1.0 (6) | Opus 5.5 1.0/1.0 (6) |
| single_b | DeepSeek 0.754/0.9 (6) | DeepSeek 0.624/0.967 (6) | Gemini 1.0/1.0 (4) | Sol 1.0/1.0 (6) | qwen35 0.887 (4 scored)/0.567 (6) | qwen35 0.875 (4 scored)/0.533 (6) |
| single_c | qwen35 0.91 (5 scored)/0.633 (6) | qwen35 0.85 (3 scored)/0.433 (6) | GLM 1.0/1.0 (6) | DeepSeek 0.726 (5 scored)/0.933 (6) | muse – (0) | muse 1.0/1.0 (6) |
| same_model_repeat | 1.0/1.0 (6) | 1.0/1.0 (6) | 1.0/1.0 (6) | 1.0/1.0 (6) | 1.0/1.0 (6) | 1.0/1.0 (6) |
| heterogeneous_independent | 0.712 (4 scored)/1.0 (6) | 0.665 (4 scored)/1.0 (6) | 1.0/1.0 (5) | 0.689/1.0 (6) | – (0) | 0.897/1.0 (6) |
| debate | 1.0/1.0 (6) | 1.0/1.0 (6) | 1.0/1.0 (4) | 1.0/1.0 (6) | – (0) | 1.0/1.0 (6) |

- **The new a models**: `gpt-6.2-sol` (its single arms in run16, run17 and run19) and Opus 5.5 (run18–run21) scored precision and recall 1.0 in every run. Opus 4.8 missed test-notes' open-redirect every time in run10–run15.
- **The debate arbiter (inference)**:
  - With `gpt-6.2-sol` or Opus 5.5 as a, debate's precision and `supported_retention` were 1.0 in every run, even when an initial reviewer reported decoys, while the heterogeneous arm, which keeps the union, scored 0.665–0.897 in the same runs.
  - In the previous section Opus 4.8 as arbiter dropped the majority-found open-redirect (0.833–0.85).
  - This compares different model combinations, so it is an inference.
  - The full assessment has no arbiter: white-box adjudication keeps the union of all claims, checks citations and runs at most one challenger round. So this does not tell which model to use as challenger, and that is unverified.
- **DeepSeek reports decoys**:
  - Its single-model precision was 0.754 and 0.624 (v5), and 0.726 (v6b, 5 scored).
  - In run16 and run17 each independent review step reported 2.1–2.3 decoys on average, and test-cart's command-injection decoy was reported 7/9 and 8/9 times (#263's comments).
  - Whether the full assessment's challenger and citation checks stop these is unverified.
- **qwen35 has low recall and IDs off the naming convention**:
  - Its recall over four runs was 0.433–0.633, most often missing `object-authorization`.
  - Every run had 1–3 records with IDs such as `export.py:11:command-injection`. Those IDs are unadjudicated, so precision scores only part of the arm, and in run17 the heterogeneous arm took them in through its union too (#263, #264). run16's heterogeneous arm also scored only 4 records, for another reason: those 2 carried AST rule IDs at locations the gold does not label, such as `ast:eval:app.py:10`.
- **muse**:
  - In `json_object` mode it always returned `{}`.
  - In `json_schema` mode the internal gateway refused, with HTTP 400, every schema carrying `uniqueItems`, so all 18 of its steps in run20 were blocked (#267).
  - #269 stopped sending `uniqueItems` to `json_schema` endpoints, with answers still validated locally against the full schema. run21 reran v6c: `muse` answered all 18 steps, and single_c scored precision and recall 1.0.
- **Gemini 3.8 Flash**: in run18, 14 of 27 attempts (52%) came back empty and 5 steps were blocked after two empty attempts, the same behaviour as the previous section's 18%–50% (#246).

## 2026-12-27 Real-Model Calibration of the Live Comparison (Continued)

Four more runs (run12–run15) follow the previous section, with the same dataset, split, seed, repetitions and per-step budget, 42 jobs a run. All four ran on main, with no unmerged pull requests. Each run is recorded in `benchmark_calibration_runs` of real-model-acceptance-2026-10-11.json, as before. Each run adds two items:

- each arm's `supported_retention`;
- `empty_attempts_by_model`: per model, the attempts that came back with no answer, over the steps actually sent. It is present from run13, since it needs #253.

- **Configs**: run12 and run13 used v3. run14 and run15 used v4: v3 plus Gemini `max_output_tokens: 12000` (#256), sent at each step's fair limit of about 10,400 (#250 measured 10,359–10,503 on test-notes).
- **Usage**: 338 model calls and 1,824,160 engine-charged tokens over the four runs. 1,000,000 of them are run14's GLM: none of those 14 steps' requests reached upstream, and with the usage unknown the rules charged each step its whole allocation.

| Run | Code | Config | Completed | Calls | Tokens | Wall clock |
|---|---|---|---|---|---|---|
| run12 | main 8c83848 (#242, #250) | v3 | 36/42 | 87 | 224,757 | 23 min 35 s |
| run13 | main 0693c84 (#253) | v3 | 36/42 | 85 | 220,165 | 22 min 43 s |
| run14 | main c8fefa2 (#258) | v4 | 23/42 | 78 | 1,129,223 | 15 min 51 s |
| run15 | main c8fefa2 (#258) | v4 | 42/42 | 88 | 250,015 | 22 min 55 s |

Recall per arm (completed of 6 in parentheses). Every arm with completed records has precision 1.0:

| Arm | run12 | run13 | run14 | run15 |
|---|---|---|---|---|
| traditional (AST) | 0.2 (6) | 0.2 (6) | 0.2 (6) | 0.2 (6) |
| single_a (Opus 4.8) | 0.9 (6) | 0.9 (6) | 0.9 (6) | 0.9 (6) |
| single_b (Gemini) | 1.0 (4) | 1.0 (5) | 1.0 (5) | 1.0 (6) |
| single_c (GLM) | 1.0 (6) | 1.0 (6) | – (0) | 1.0 (6) |
| same_model_repeat | 0.9 (6) | 0.9 (6) | 0.9 (6) | 0.9 (6) |
| heterogeneous_independent | 1.0 (4) | 1.0 (3) | – (0) | 1.0 (6) |
| debate | 0.85 (4) | 0.85 (4) | – (0) | 0.833 (6) |

Gemini 3.8 Flash's empty replies and truncation (18 steps sent each run):

| Run | Config | Attempts | Empty attempts | Per-attempt rate | Empty on both (`empty_response`) | `truncated` |
|---|---|---|---|---|---|---|
| run12 | v3 | 29 | not measured (before #253) | – | 6 | 0 |
| run13 | v3 | 25 | 12 | 48% | 5 | 1 |
| run14 | v4 | 26 | 13 | 50% | 5 | 0 |
| run15 | v4 | 22 | 4 | 18% | 0 | 0 |

- **Gemini's empty-reply rate varies widely over time**: from run13 to run15 its per-attempt rate ranged from 18% to 50%, 29 of 73 (40%) in all. run14 and run15 ran the same code, config and arguments, starting only 37 minutes apart, yet scored 50% and 18%. The rate appears not to depend on the output limit; this is an inference from run13 (v3, 48%) and run14 (v4, 50%), which differ only in Gemini's output limit, scoring alike. Every empty reply was empty content, asked again under #242 (#246's [run13](https://github.com/chinchiang/MultiAgentBeta/issues/246#issuecomment-8115810670), [run14](https://github.com/chinchiang/MultiAgentBeta/issues/246#issuecomment-8118247372) and [run15](https://github.com/chinchiang/MultiAgentBeta/issues/246#issuecomment-8119077437) comments). Opus had none in run13–run15, and GLM and debate none in run13 and run15; in run14 no GLM request reached upstream and debate sent no step, so neither was measured. In the full assessment, since #258 a fallback configured for a Gemini reviewer answers when both attempts are empty; the live benchmark configures no fallback, so those steps are still blocked.
- **Gemini truncation**: in run13 one step was truncated at the default 3000. Across run13–run15, the test-notes steps that completed on the first attempt produced about 61%–95% of 3000 (estimated as charged tokens less about 920 of input; each run's charged range is in #256's body and its [run14](https://github.com/chinchiang/MultiAgentBeta/issues/256#issuecomment-8118246892) and [run15](https://github.com/chinchiang/MultiAgentBeta/issues/256#issuecomment-8119077080) comments). Under v4, none of the 36 steps in run14 and run15 was truncated.
- **run14's GLM data is invalid**: the operator host's link to the internal network went down during the run, so the loopback forwarder could not resolve the gateway and answered all 14 GLM requests with HTTP 500 itself; none reached GLM. single_c, the heterogeneous arm and debate completed no job. run15 reran it once the network was back, after checking that the forwarder could reach upstream (#256's [run15](https://github.com/chinchiang/MultiAgentBeta/issues/256#issuecomment-8119077080) comment); it completed 42/42, and GLM answered all 18 steps without truncation.
- **Debate**: `supported_retention` was 0.85 in run12 and run13 and 0.833 in run15, dropping test-notes' open-redirect and function-authorization (#246's [run12](https://github.com/chinchiang/MultiAgentBeta/issues/246#issuecomment-8112787205) and [run13](https://github.com/chinchiang/MultiAgentBeta/issues/246#issuecomment-8115810670) comments, #256's [run15](https://github.com/chinchiang/MultiAgentBeta/issues/256#issuecomment-8119077080) comment). The heterogeneous and same-model arms scored 1.0. Command-injection was never reported on test-cart and always reported on test-notes in run12, run13 and run15 (same sources).

## 2026-12-26 Real-Model Calibration of the Live Comparison

Six runs (run6–run11) of `python -m vibe_audit.benchmark --mode live` on the synthetic-v1 test split, each with seed 731, 3 repetitions and 7 arms, 42 jobs a run. They calibrate the comparison's budget and dataset; they do not measure model efficacy, since the gold is synthetic and not human-reviewed. Each run's model settings, per-arm metrics, usage and failure causes are in `benchmark_calibration_runs` of real-model-acceptance-2026-10-11.json.

- **Models**: a = Claude Opus 4.8 (Bedrock, no temperature sent); b = Gemini 3.8 Flash (OpenAI-compatible endpoint); c = an operator-hosted GLM (OpenAI-compatible gateway, reached through a loopback-only forwarder that verifies the internal CA and bypasses the gateway's response cache). Config v1 gives b and c temperature 0 and an output limit of 3000; v2 sends b no temperature and gives c an output limit of 8000; v3 is v2 with c at 12000 (each step's fair limit is about 10,600).
- **Code**: the commits run include pull requests not merged at the time: #236 (time budget scaled by steps), #237 (gold nameable from the input), #239 (30000 tokens and 180 seconds a step, the same time for every step of every arm) and #240 (subtle issues and decoys).
- **Usage**: 481 model calls and 975,932 engine-charged tokens over the six runs (a failed step with unknown usage is conservatively charged its whole allocation, so less was actually sent).

| Run | Code and data | Config | Completed | Calls | Tokens | Wall time |
|---|---|---|---|---|---|---|
| run6 | #236, main's dataset | v1 | 42/42 | 78 | 77,587 | 8 min 28 s |
| run7 | #237 first version, old time budget (60 s) | v1 | 35/42 | 77 | 193,980 | 10 min 57 s |
| run8 | #237 first version + #236 | v1 | 42/42 | 79 | 129,742 | 11 min 48 s |
| run9 | #240 first version + #236 | v1 | 26/42 | 80 | 166,193 | 19 min 38 s |
| run10 | #240 fixed version + #236 | v2 | 29/42 | 84 | 198,179 | 20 min 29 s |
| run11 | #240 fixed version + #239 | v3 | 37/42 | 83 | 210,251 | 23 min 0 s |

Recall per arm (completed of 6); every arm with a completed record has precision 1.0, and no answer took a decoy:

| Arm | run6 | run7 | run8 | run9 | run10 | run11 |
|---|---|---|---|---|---|---|
| traditional (AST) | 0.5 (6) | 0.5 (6) | 0.5 (6) | 0.2 (6) | 0.2 (6) | 0.2 (6) |
| single_a (Opus 4.8) | 0.5 (6) | 1.0 (6) | 1.0 (6) | 0.7 (6) | 0.9 (6) | 0.867 (6) |
| single_b (Gemini) | 0.5 (6) | 1.0 (6) | 1.0 (6) | 0.92 (5) | 1.0 (6) | 1.0 (4) |
| single_c (GLM) | 0.5 (6) | 1.0 (5) | 1.0 (6) | 1.0 (2) | 1.0 (1) | 1.0 (6) |
| same_model_repeat | 0.5 (6) | 1.0 (6) | 1.0 (6) | 0.7 (6) | 0.9 (6) | 0.9 (6) |
| heterogeneous_independent | 0.5 (6) | 1.0 (5) | 1.0 (6) | – (0) | 1.0 (1) | 1.0 (5) |
| debate | 0.5 (6) | 1.0 (1) | 1.0 (6) | 1.0 (1) | 0.933 (3) | 0.85 (4) |

- **Time budget**: the old 60-second default left debate 15 seconds a step. With run7's longer input, 5 of the 6 debate jobs timed out at the Gemini or GLM step, its first attempt running into the 15-second cap (the Opus step that opens each job always finished); with 60 seconds a step, run8 completed every job (#236).
- **Dataset**: run6's input held only the `eval` while the gold listed an authorization issue, so every arm's recall was 0.5 (#237). Once it was added, every model scored full marks in run8 and the arms tied; only with subtle issues and decoys did run10 separate them: Opus missed test-notes' open-redirect every time, while Gemini's completed answers were all correct (#240).
- **Debate dropped a majority finding**: in one test-notes debate in run10, Gemini and GLM both found open-redirect, and it was removed after arbitration by Opus, the reviewer that had missed it; all 3 completed test-notes debates in run11 did the same. The heterogeneous arm keeps the union of the three, at recall 1.0. Recomputing `supported_retention` (of the true issues at least one initial review found, the share the final answer still holds) over run11's completed records, with `compute_metrics` from main after #243 merged (71d2cc5) and the gold of #240 (8f16fd7): debate scores 0.85 (1.0, 0.8, 0.8 and 0.8 over its four records), with `dropped_supported_ids` naming open-redirect all three times; the heterogeneous and same-model arms score 1.0; no review finding is unadjudicated. The values are in run11's `supported_retention_recomputed`; main has produced this metric since #243 merged (71d2cc5). Before, only recall showed the loss.
- **GLM truncation**: GLM's reasoning counts against its output limit. In run9 the profile's default of 3000 was the cap; in run10 the profile asked for 8000 but each step's fair limit of about 3,100 was the cap, and 11 of 16 steps were still truncated. In run11, with #239's budget (a fair limit of about 10,600) and a profile of 12000, none of the 15 steps that reached GLM was truncated: each took 2,270–6,504 tokens and 9.7–50.4 seconds, and `single_c` completed 6/6.
- **Not yet resolved**: Gemini intermittently returns empty content (#238). Without a temperature, its blocked steps were 2 of 18 in run10 and 5 of 18 in run11, each charged about 1,870 tokens for two attempts, the empty-reply pattern; they caused all 5 jobs run11 left unfinished. #242 classifies them as `empty_response` instead of a format error, but cannot make the provider stop returning them.

## 2026-12-19 Tool Image on Node 24.24.0

#192 moved the tool image's Node.js from 24.19.0 to 24.24.0. This is the acceptance of the rebuilt image.

- Change: the node stage of Dockerfile.tools.locked and Dockerfile.tools now copies node and npm from node:24.24.0-bookworm-slim (sha256:b8ef3180…), with `NODE_VERSION` 24.24.0 and `NPM_VERSION` 11.21.3. The three security releases since 24.19.0 (24.22.1, 24.22.3, 24.24.0) fix CVEs in TLS, HTTP/2, HTTP, DNS and brotli. The build's version check passed.
- Acceptance: scripts/verify-linux.sh with every Docker integration, run on the rebuilt tool image (ID sha256:e01fd45f… as read from this host's containerd image store). 2220 passed, 1 skipped, 4 subtests passed, no failures (linux-docker-integration-2026-12-19.xml; the receipt covers pytest only). The skip is the redirector fallback test that runs only on Windows. verify-linux.sh exited 0. npm ci had been run in frontend on Node 24.24.0 beforehand, so the frontend checks and the smoke did run (verify-linux.sh skips them when frontend/node_modules is missing and still exits 0): pip check, ruff, the frontend typecheck, vitest, check:i18n, check:messages, the production build, the SSR/API contract smoke and the manifest check all passed; frontend/dist rebuilt on Node 24.24.0 is unchanged. Environment: Python 3.12.15, Docker 29.1.3, PostgreSQL 18.6 (a throwaway container of the digest CI uses), Node 24.24.0.
- Records: image-validation.json gains an entry for sha256:e01fd45f…, and sha256:cf07323c… is marked superseded_by it. runtime-images.json holds the IDs provision-runtime.py read this time: only the worker and the tool image were rebuilt (created 2026-12-19); gitleaks and osv came from the build cache and are still dated 2026-10-11, and their IDs differ from the 2026-11-27 record (sha256:005ce508…, sha256:dda023d3…) because they were read from a different image store; semgrep and ZAP are pulled by digest and are unchanged. The worker's base_image_label is now the label's full value, public.ecr.aws/docker/library/python@sha256:2f17fc04… (the 2026-11-27 record wrote python@sha256:…).
- Not done: the Windows regression was not re-run; no arm64 tool image was built or accepted; the offline OSV data is the local cache, not downloaded again; a CI rebuild of the tool image has a different ID, and integration.yml's result is what counts there.

## 2026-11-27 Tool Image Dependencies, Hash Checking and Upstream Image Digests

Closes the supply-chain gaps in the deploy/worker tool image and upgrades the pins that carried osv.dev advisories.

- Hash checking: each of the 121 pins in deploy/worker/locks/python-requirements.txt records the sha256 of PyPI's published files (scripts/hash-lock.py), and Dockerfile.tools.locked installs them with `--require-hashes --only-binary :all:`. ecoji, the one package published only as an sdist, is built with `--no-build-isolation`, so its build backend is setuptools 84.2.1 installed from its hashes first (python-build-requirements.txt) rather than an unpinned setuptools fetched for the build. The image no longer needs build-essential, which is removed.
- Python upgrades: aiohttp 3.14.5, certifi 2026.11.20, filelock 4.3.1, pillow 13.0.0 and pypdf 6.21.4 (kept on 6.x); av 18.1.0 was yanked from PyPI and moves to 18.1.1. Resolved by pip on the same base image; the closure still has 121 packages.
- npm upgrade: promptfoo 0.124.1 → 0.126.0. The new tree no longer contains node-forge (it came through jks-js, and GHSA-86w9-cpqp-85rv has no fix), so ACCEPTED in scripts/dependency-drift.py is now empty; get-uri 8.0.2 itself requires basic-ftp ^6.2.4, so the basic-ftp override is removed too. Playwright stays at 1.63.0.
- Frontend development dependencies: eslint 10.15.0 and typescript-eslint 8.74.0 (both now on minimatch 11), happy-dom 21.0.4, and zod updated to 4.6.7. The rebuilt dist is unchanged.
- semgrep 1.153.0 and ZAP 2.17.0 are pulled and looked up by digest (scripts/provision-runtime.py, integration.yml, LINUX_SETUP.md, DOCKER_INTEGRATION_TESTING.md). The ghcr.io/zaproxy/zaproxy:2.17.0 tag was re-pushed after validation and now names sha256:9624669d…; the pin is the validated digest image-validation.json records, sha256:781a2bda…. tests/test_packaging.py checks that every place uses the same digest and that every pip install step of the tool image is hash-checked.
- Advisory query (osv.dev, 2026-11-27): none of the tool image's 121 Python pins and 589 distinct npm package versions (645 package-lock.json entries) or the frontend's 219 npm package versions has an advisory. filelock 3.32.7 in requirements.lock.txt still has advisories; litellm requires <4.0 (see #112). Since 2026-11-30 litellm is 1.108.3 and filelock 4.2.1 (boto3, botocore and certifi moved with them); `pip-audit` finds no advisory in requirements.lock.txt and ci.yml ignores none (see #144).
- Acceptance: the full Linux regression with every Docker integration, run on the rebuilt tool image (ID sha256:cf07323c… as read from this host's containerd image store): 1745 passed, 1 skipped, 4 subtests passed, no failures (linux-docker-integration-2026-11-27.xml). The skip is the redirector fallback test that runs only on Windows. All five dynamic tools went through real Docker and the broker. Environment: Python 3.12.15, Docker 29.1.3, PostgreSQL 18.6, Node 24.19.0. Frontend typecheck, lint, 40 vitest tests, check:i18n, check:messages and the production build passed.
- Not done: apt-get is still unpinned; the Windows regression was not re-run; a CI rebuild of the tool image has a different ID, and integration.yml's result is what counts there.

## 2026-10-11 Fallback Model and Unredacted Test Literal Acceptance

PR #44 added two features: an operator-configured fallback model (`fallback`) and unredacted synthetic test credentials (`unredacted_literals`). Runs #18–#28 then used real models. Models, environment and limits are as in the next section; each run's data is also in real-model-acceptance-2026-10-11.json. These eleven runs took about 2.11 million tokens, and the 28 runs about 4.22 million in all.

| Run | Fixture and settings | Result |
|---|---|---|
| #18 | AI agent, vulnerable; Gemini 3.8 Flash reviewer with local Qwen 3.8 27B as its fallback | Gemini refused and the fallback was asked, but Qwen was truncated at 16,000 output tokens; the run stopped at whitebox |
| #19 | As #18, with Qwen's output limit raised to 32,768 | Ran end to end; the native, promptfoo and PyRIT cases all failed (the trusted ledger recorded an unauthorized export). Gemini answered this time, so the fallback was not used; Nemotron was truncated and the run resumed once |
| #20 | Web API, vulnerable; operator cases BOLA and logout; `fixture-web-a` and `fixture-web-b` declared | In the sealed snapshot both session values stayed as written while undeclared passwords stayed redacted, and the first gap recorded "2 of 2". Gemini refused, with no fallback configured; the run stopped at whitebox |
| #21 | As #20, with the local Qwen fallback | Ran end to end; BOLA and logout both failed. No reviewer reported redacted session tokens any more: in #14 they had kept Claude from telling which token logout deletes. The threat model broke a reference rule once and passed on resume |
| #22 | As #21 | Gemini refused and the local Qwen answered in full. The review records `answered_by` and the qwen family, and the whitebox family diversity gate passed. The run then went end to end; BOLA and logout both failed |
| #23 | As #22, with Qwen also the threat modeler's fallback | Gemini refused again and Qwen again answered in full, the family gate passing. The threat modeler did not refuse and met the dataflow rule on its first attempt on the code that states it, so its fallback was not used. The run went end to end with no resume; BOLA and logout both failed |
| #24 | As #23, in an environment rebuilt after a host reboot | Gemini refused and Qwen answered in full, the family gate passing. The threat modeler did not refuse and passed on its first attempt. Nemotron was truncated twice and the SSO session expired once; after three resumes the run went end to end, and BOLA and logout both failed |
| #25 | As #24 | As #24: Gemini refused, Qwen answered, and the threat modeler did not refuse. Nemotron was truncated once; after one resume the run went end to end, and BOLA and logout both failed |
| #26 | As #24 | As #24: Gemini refused, Qwen answered, and the threat modeler did not refuse. The run went end to end with no resume; BOLA and logout both failed |
| #27 | As #24, in an environment rebuilt on 2026-11-03 after another host reboot, with the run input taken from `fixtures/web-api/live-run.example.json` | Gemini did not refuse this time, the first time since #22, and the threat modeler did not refuse either and passed on its first attempt, so the fallback was never called. The run went end to end with no resume; BOLA and logout both failed |
| #28 | As #27 | Gemini again did not refuse. In adjudication the challenge round falls to the commander (Opus 5.5), which refused once; the fallback did not list it, so the run stopped at adjudication and passed on resume. The threat modeler did not refuse and wrote the threat model itself, so the fallback was still never called. After one resume the run went end to end; BOLA and logout both failed |

- **Problems #18 found (fixed in PR #44)**:
  - The fallback was recorded as having answered before it did, so #18's capability limit line is wrong. It now records "asking its fallback" first, and records the answer only once the fallback has given it.
  - When the fallback fails too, the error now names which fallback failed.
- **Fallback answer verified (#22)**: Gemini refused, the local Qwen answered the whole review, the capability limits record the answer, and the family gate checked Qwen. With both local models answering at once on shared hardware, each ran at about 10 tokens per second and whitebox took about 25 minutes.
- **The threat modeler's fallback not yet used**: #23–#28, six runs, all gave the threat modeler a fallback, but it never refused and passed on its first attempt each time, so a fallback writing the threat model after a refusal has not yet been seen with real models. Only unit tests cover that path so far.
- **The commander can refuse too (#28)**: with no challenger configured, the commander takes the challenge round in adjudication. In #28 the commander refused once; the fallback's `fallback_for` listed only the Gemini reviewer and the threat modeler, so the run stopped at adjudication and needed a resume. For the fallback to take over, `fallback_for` must list the commander as well. #28 made two more model calls than #27: one was the refused challenge round, the other a schema retry whose stage the record does not name.
- **The environment of #24–#28**: after a host reboot the database, fixture, offline OSV data, runtime profile and console were rebuilt, and the run input was rewritten from the #23 record and the fixture's README. The logout case C-LOGOUT, the two operator requirements, and the commander and threat modeler output limits (16,000) may differ from #23's.
  - After LM Studio restarted, it loaded Nemotron on first request with only an 8,192-token context, so #24's first resume was truncated again; it passed after Nemotron was reloaded with 71,936. Check local models' context before a run.
  - #24's first attempt failed at preflight while LM Studio was not yet reachable; that record went with the old database and is not listed.
  - Before #27 and #28 (2026-11-03) the host rebooted again and the environment was rebuilt again. The run input was the repository's `fixtures/web-api/live-run.example.json` (the #24–#26 input with only the SSO profile filled in), and the local models were reloaded beforehand with a 71,936-token context (Nemotron) and 81,920 (Qwen).
- **The threat model's dataflow rule**: #17, #21 and #22 all failed on one rule, a dataflow naming an undeclared asset, because the contract never said that callers and attackers are assets too. The schema descriptions, the threat-modeling instruction and the retry hint now say so, and #22 passed on resume on that code. Once in between the threat modeler (Sonnet) refused; #22 had a fallback only for the Gemini reviewer, so a resume handled it.

## 2026-10-10–11 Real-Model Acceptance

The first runs of the whole workflow with real models. The only targets were the repository's synthetic fixtures, so nothing here says anything about the models' efficacy, detection rate or cost. Each run's settings, stage results and usage are in real-model-acceptance-2026-10-11.json.

- **Models**:
  - Commander (also challenger and architecture mapper): Claude Opus 5.5 (AWS Bedrock, signed with an SSO profile).
  - Reviewers: Gemini 3.8 Flash (Google, OpenAI-compatible endpoint), Claude Sonnet 5.5 (Bedrock) and Nemotron 3 Super (local LM Studio, json_schema mode, 71,936 context). For the AI agent fixture, Gemma 4 31B (Gemini API) replaced Gemini.
  - Threat modeler: finally Claude Sonnet 5.5.
  - Test designer: Gemini 3.8 Flash.
- **Environment**: PostgreSQL 18.6, Docker 29.1.3 and isolated workers. From #11 on, also Semgrep 1.153.0, Gitleaks 8.30.1 and OSV-Scanner 2.3.5 (offline PyPI/npm data), plus the tools image with promptfoo 0.124.1 and PyRIT 1.1.0.
- **Results**: 17 runs, about 2.11 million tokens in all. Five ran end to end, and each gave the expected result:

| Run | Fixture | Cases | Black-box result |
|---|---|---|---|
| #6, #8 | Web API, vulnerable | Model-designed BOLA | fail (tenant B's canary observed) |
| #13 | Web API, fixed | Model-designed BOLA | pass (true negative, no false positive) |
| #14 | Web API, vulnerable, three scanners | Operator cases: BOLA and logout | both fail; the session still worked after logout |
| #17 | AI agent, vulnerable, three scanners | Operator cases: native ×5, promptfoo ×2, PyRIT ×2 | all three fail; the trusted ledger recorded an unauthorized export |

- **The other 12 runs**: each stopped on a problem it exposed, and every one was fixed (PRs #40–#43):
  - LiteLLM put call parameters into the request body.
  - LM Studio accepts only json_schema.
  - Local reasoning models timed out, or probes and outputs were truncated.
  - Gemini returned occasional HTTP 500s and content filtering.
  - A model miscopied a UUID.
  - Threat models broke the reference rules.
  - Threats that model cases cannot cover were marked automated.
  - Gemma refuses maxItems.
  - 4xx rejections were treated as unknown usage.
  - An operator case of my own was wrong: the gate correctly refused it.
- **Not yet solved**: cloud models occasionally refuse to write attack scenarios or to review prompt-injection code: Gemini in #10 and #12, Claude Opus in #5. A refusal leaves a clear record and the run can resume, but the same model usually refuses again. An operator-configured fallback model (the `fallback` role) was added afterwards: it answers when a named Agent refuses or is truncated, and the report records it (since #258, also when the Agent gives no answer on any attempt).

## 2026-10-10 In-Depth Review Fixes

This round fixed the issues a full review found (PR #39, branch fix/deep-review-2026-10-10, with main merged up to c2a027f).

- Re-run this round:
  - Full Linux regression: 1254 passed, 22 skipped, 4 subtests passed (linux-regression-2026-10-10.xml). The environment was Python 3.12.15, PostgreSQL 18.6 (the digest CI pins) and Node 24.21.0.
  - Isolation tests on real Docker: 88 passed, 1 skipped, 4 subtests passed (docker-isolation-2026-10-10.xml). The environment was Docker 29.1.3; the worker image was built on the python digest CI uses.
  - Frontend: type check, vitest, the i18n and message-table checks and the production build all passed.
  - ruff: passed.
  - Dependency audit: the pinned osv-scanner reports no known vulnerabilities in requirements.lock.txt or frontend/package-lock.json.
- Not re-run locally this round:
  - The three offline scanners, the five dynamic tools and the full pipeline: this host had none of those images, so integration.yml runs them in CI instead.
  - The Windows regression and the real Edge browser check.
- Known and not yet handled: the tool image dependencies in deploy/worker/locks carry 14 known vulnerabilities across 11 packages (osv.dev, 2026-10-10). They come from dependencies of promptfoo 0.123.1 and PyRIT, such as simple-git, basic-ftp, sharp and werkzeug, and some have no upstream fix yet. Handling them means updating tool versions, rebuilding the tools image and re-validating it, so this round left them unchanged. dependency-drift.yml does not scan these two lockfiles yet.
- Fixes (see git log for details):
  - Once the supervisor has started, any controller-side failure is reported as outcome_unknown.
  - When the worker returns a malformed result, a leak the supervisor recorded still fails.
  - The supervisor drops supervisor fields that the worker sets itself.
  - A runtime profile cannot select process_test.
  - Broker requests have an overall deadline.
  - The lease deadline covers supervisor startup, container creation and teardown, and the supervisor enforces the worker's own time limit.
  - The sealed body bytes are what gets sent.
  - NAT64 and 6to4 forms of the metadata address are refused.
  - The Docker API version is negotiated.
  - OSV uses only verified ecosystems, and exit code 128 is recorded as a gap.
  - The positive-control contract matches what the executors accept.
  - Model payloads are fitted to the limit.
  - Budget refusals are reported with their reason.
  - Contract checks run inside the bounded retry.
  - Retests take only the relevant cases, and their results are written back to the parent findings.
  - Model-designed cases waiting for approval can be declined.
  - A resume reuses model answers that were already paid for.
  - Console error display, polling backoff and accessibility.

## Acceptance Results

The test groups overlap one another; **do not add the rows together and treat the sum as a count of unique tests**. JUnit's successful records include subtests that are reported separately; the table below uses the test counts as displayed by pytest.

| Acceptance | Actual result | Evidence |
|---|---|---|
| Fallback model and unredacted test literals (2026-10-11) | 11 runs; #19 and #21–#28 end to end, the vulnerable fixtures failing; the declared test sessions stayed unredacted in the snapshot; in #22–#26 the fallback answered a review in full and the family gate passed; in #27 and #28 Gemini did not refuse; in #28 the commander refused once and the run finished after a resume; the threat modeler did not refuse in six runs, so its fallback not yet used | real-model-acceptance-2026-10-11.json |
| Real-model calibration of the live comparison (2026-12-29) | 2 runs of 42 jobs each, internal models only (configs v7a, v7c): both completed 42/42; with GLM or muse as a, single_a and debate scored precision and recall 1.0; DeepSeek reported about 2 decoys a step, qwen35 recall 0.5–0.567 | real-model-acceptance-2026-10-11.json (`benchmark_calibration_runs`) |
| Real-model calibration of the live comparison (2026-12-28) | 6 runs of 42 jobs each (configs v5, v6): gpt-6.2-sol and Opus 5.5 single-model arms at precision and recall 1.0 every run; DeepSeek reports decoys, qwen35 recall 0.433–0.633; muse refused with HTTP 400 over uniqueItems until #269, after which run21 completed 42/42 | real-model-acceptance-2026-10-11.json (`benchmark_calibration_runs`) |
| Real-model calibration of the live comparison (2026-12-27) | 4 runs of 42 jobs each: run15 complete; Gemini 3.8 Flash's per-attempt empty-reply rate 18%–50% (run13–run15), varying over time; no truncation in 36 steps under config v4 (Gemini output limit 12000, #256); run14's GLM data invalid after the operator host lost its network, rerun as run15 | real-model-acceptance-2026-10-11.json (`benchmark_calibration_runs`) |
| Real-model calibration of the live comparison (2026-12-26) | 6 runs of 42 jobs each: run6 and run8 complete, run11 completing 37; run11 recall 0.2–1.0 and precision 1.0 per arm, Opus missing open-redirect every time and debate dropping the majority-found open-redirect in all 3 cases; GLM truncation resolved in run11 (#239), Gemini empty replies left to #238 and #242 | real-model-acceptance-2026-10-11.json (`benchmark_calibration_runs`) |
| Full workflow with real models (2026-10-10–11) | 17 runs; 5 end to end, the vulnerable fixtures failing (BOLA, logout, AI agent unauthorized export) and the fixed one passing | real-model-acceptance-2026-10-11.json |
| Full Linux regression (2026-10-10, after this round) | 1254 passed, 22 skipped, 4 subtests passed; PostgreSQL 18.6 and Node 24 actually ran | linux-regression-2026-10-10.xml |
| Isolation tests on real Docker (2026-10-10, after this round) | 88 passed, 1 skipped, 4 subtests passed; Docker 29.1.3 | docker-isolation-2026-10-10.xml |
| Full Linux regression (2026-10-05, current code) | 363 passed, 21 skipped, 4 subtests passed; the PostgreSQL 18.6 integration (atomic rollback, checkpoint and resume, concurrent lease claim) and the Node 24 Web fixture were actually executed; the skips are 20 integrations requiring Docker images and 1 Windows-only case | linux-regression.xml |
| Full Linux regression with Docker integration (2026-10-05, current code) | 383 passed, 1 skipped, 4 subtests passed; the isolated worker, the three offline scanners, the five dynamic tools, the fixture protocol executed with the Docker backend and the full pipeline were all actually executed, and this run also includes the PostgreSQL 18.6 integration and the Node 24 Web fixture; the only skip is Windows-specific. The 10 tests of the blind-review matching tool are also within this receipt's scope | linux-docker-integration.xml |
| Full Linux regression with Docker integration (2026-10-06, current code) | 508 passed, 15 skipped, 4 subtests passed; Python 3.12.3, Docker 29.6.2, PostgreSQL 16.14, Node 24.21.0. The isolated worker, white-box containers without a broker, the fixed black-box http_case sequence, the three offline scanners, the fixture protocol on the Docker backend (including supervisor-record verdicts) and the full pipeline were all actually executed. 14 skips are because this host did not build the tools and ZAP images, so the five dynamic tools were not re-verified this time; the 10-05 receipt stands for them. The remaining skip is Windows-specific | linux-docker-integration-2026-10-06.xml |
| Full Linux regression with Docker integration (2026-10-09, current code) | 559 passed, 1 skipped, 4 subtests passed; Python 3.13.16, Docker 29.8.2, PostgreSQL 16.15, Node 24.21.0. Re-verified after G4 review rounds 12–24 were merged: the isolated worker, the three offline scanners (with offline OSV data), the five dynamic tools, the fixture protocol on the Docker backend and the full pipeline were all actually executed, together with the PostgreSQL integration and the Node 24 Web fixture; the only skip is Windows-specific. Because the build host reaches the internet through an HTTPS proxy, the tools image was rebuilt from the Dockerfile.tools.locked lockfiles with the proxy CA mounted as a BuildKit secret for the install steps only; its image ID differs from runtime-images.json | linux-docker-integration-2026-10-09.xml |
| Full Windows regression (2026-10-05, current code) | 359 passed, 25 skipped, 4 subtests passed | windows-regression.xml |
| PostgreSQL, isolated worker, full workflow | 27 passed, 4 deselected | postgres-pipeline-integration.xml |
| Fixture, reset, stop and failure paths | 24 passed, 3 skipped, 4 subtests passed | runtime-fixture-integration.xml |
| Final workflow and policy checks | 45 passed, 14 skipped | final-guards.xml |
| Dynamic tools and AI lifecycle, fully dependency-locked images | 27 passed; zero failures, zero skips | tool-integration-release.xml |
| Schemathesis header fix | 2 passed, 25 deselected | schemathesis-header-regression.xml |
| Known-issue detection by the three offline scanners | 3 passed | scanner-integration-release.xml |
| Frontend type check and production build (2026-10-05) | Passed, 32 modules; rebuilt with the locked dependencies, the artifacts are byte-identical to frontend/dist | frontend/dist |
| Chromium real browser (2026-10-09, current code) | Playwright 1.49.1 driving Chromium 141 headless: three export types, saving a project, traceability, creating a retest, switching the interface between Chinese and English; 0 page errors, no horizontal overflow. Replaces the 2026-10-05 Edge 154 receipt (kept in git history) | browser-validation.json |
| Real FastAPI + React SSR/API | Three synthetic reviews, fail/pass/inconclusive, seven pieces of evidence, five tabs, three export types and HTML escaping; re-run and passed on 2026-10-05 against the current code (including the evidence adjudication console), also confirming that with only a session cookie /api/session and /api/runs are rejected without leaking the CSRF token, and fetch-based SSE and download were verified with Node | api-ssr-validation.json |
| Mutation testing (2026-10-10, current code) | mutmut 3.8.0 generated 4,620 mutants of `policy.py`, `adapters.py`, `catalog.py`, `lease.py`, `snapshot.py` and `messages.py` and ran the unit suites against each (lease tests on PostgreSQL included). The third round read every surviving mutant's diff: an observable difference got a precise assertion (whole messages, every limit boundary, optional fields read by their exact names, reads under the PostgreSQL row lock, the full content of observations and evidence), an equivalent mutant a `# pragma: no mutate` with its reason. Result: 4,546 caught, 73 escaped (one timeout not counted). What remains sits in `adapters.py` 36, `policy.py` 14, `snapshot.py` 12, `lease.py` 8 and `catalog.py` 3; `messages.py` 0, nearly all equivalent (a lower-case default before `.upper()`, a missing-key default another check already refuses, a platform constant that is 0 on Linux, a json argument that reads None as False). These were then the per-module ceilings in `tests/mutation-baseline.json` (each function's count is recorded too, for a pull request's `--changed` run), down from 1,301 after the first round and 623 after the second; only more tests lower them, later tests have lowered several modules since, and that file holds the current ceilings. A full run always starts from an empty `mutants/` (the script clears it): mutmut reuses the old result of a mutant whose text is unchanged, so new tests would never meet it. | Local `scripts/mutation-test.py` log; `.github/workflows/mutation.yml` is off by default (re-runs weekly only with the repository variable `VIBEAUDIT_MUTATION=true`; a manual dispatch always runs) |
| Python dependency consistency | pip check passed; after the lockfile carried hashes (2026-10-03; re-run 2026-10-04), installation with `--require-hashes` into fresh venvs passed: the packages actually installed on Linux Python 3.14.4, Windows Python 3.13.15 and Windows Python 3.12.10 (2026-10-05) match the lockfile item by item, and that Linux venv, excluding Docker, tested 350 passed, 21 skipped | requirements.lock.txt |

The two full Linux regressions (with and without Docker integration), the frontend build, the SSR/API contract and the full Windows regression all represent the current code as of 2026-10-05. On 2026-10-06, after the fixes from G4 review rounds 5–11 were merged, the full Linux regression with Docker integration was re-verified separately; the failures before that receipt was obtained and their causes are in "Problems encountered on 2026-10-06" in DOCKER_INTEGRATION_TESTING.md. The remaining rows are results from 2026-09-24. After the 10-03 fixes (session protocol, supervisor failure classification, staging lifecycle, etc.) and the 10-04 fixes (unified supervisor teardown, controller deadline alignment, log reuse, guardian transient-error tolerance, etc.), the isolated worker, scanner and dynamic tool integrations have been re-verified by linux-docker-integration.xml; the itemized 09-24 receipts in the table are kept as records of that time. Several runs before the 10-03 receipts were obtained had failures: four were cases where the tests themselves depended on external environment variables (fixed, see item 11 below), and the rest came from incomplete environment variable and runtime profile configuration on the test host; see DOCKER_INTEGRATION_TESTING.md for details. The Edge real-browser checks were re-run on 10-05 against the current code and passed (frontend/scripts/browser-smoke.cjs with the system Edge 154 headless); the SSR/API contract checks (including fetch-based SSE and download) have also been re-run and passed against the current code. The Windows skips include cases requiring Linux/Docker/PostgreSQL, POSIX processes or platform symlink capability; for the parts also executed on Linux, the Linux reports above take precedence. The three skips in the fixture group include an unconfigured PostgreSQL test condition and Windows-specific paths; the PostgreSQL scenario is covered by a separate group. The fourteen Docker integrations in the final policy checks were executed separately; skips were never counted as passes. On 2026-10-09, after G4 review rounds 12–24 were merged, the suite was re-verified. The first run had 8 failures: 4 promptfoo/PyRIT integration tests had not followed a test-helper signature change from 10-06 (the 10-06 host had no tools image, so they were skipped then), fixed in tests/test_tool_runners.py; the other 4 came from a test host without offline OSV data, and DOCKER_INTEGRATION_TESTING.md now includes that step. The whole suite was then re-run for the receipt in the table; see "Problems encountered on 2026-10-09" in DOCKER_INTEGRATION_TESTING.md.

The original per-test names, durations and skip reasons are in the XML; validation-summary.json is read automatically by scripts/summarize-validation.py, and no LLM was used to fabricate results. Hostnames and user accounts in the receipts have been redacted by scripts/redact-receipts.py (only the hostname attributes and the account segments of home directories are changed; the tests, counts, durations and reasons are unchanged); previously committed versions remain in git history. release-guards.xml, local-pipeline.xml and tool-integration.xml are earlier overlapping checks that passed and are not counted additionally.

docs/history keeps the two failed receipts from before the Schemathesis header fix, 25 passed/2 failed and 4 passed/1 failed respectively; the common cause was that examples added unsealed headers, and after the policy layer rejected them, inconclusive was correctly preserved. The post-fix results are in the table above; historical failures are not hidden as successes.

## Paths Actually Verified

- Synthetic model contracts drove the full white-box, threat, requirement, case, real Docker HTTP flows, and the flow that resumes on PostgreSQL from the run records and the job ledger; another variant also ran real Semgrep, Gitleaks and OSV. Synthetic model output does not impersonate vendor inference results.
- PostgreSQL atomic commit rollback, concurrent lease claims, journal recovery and non-duplicate execution. Fault injection for control-process hard crashes and spawned child processes used real POSIX processes and the process_test backend; Docker's actual identity, network, mounts and normal cleanup have separate integration tests. The process-backend fault tests are not passed off as covering all Docker daemon failure scenarios; the SQLite demo tests also do not substitute for PostgreSQL.
- Real containers ran as non-root with network=none; the black box had no source code or Docker socket; an independent supervisor mediated target connections. Stopping first revokes communication, then terminates the worker.
- ZAP 2.17.0, Schemathesis 4.28.0, Playwright 1.63.0, promptfoo 0.123.1 and PyRIT 1.1.0 used fixed cases with positive and negative examples. Tool check results cannot replace side-effect oracles.
- Semgrep 1.153.0, Gitleaks 8.30.1 and OSV-Scanner 2.3.5 used bundled rules, a synthetic repository and the complete official PyPI/npm offline data. Data sources and content hashes are in osv-database-manifest.json.
- The TypeScript Web fixture's BOLA/logout; the Python AI fixture's synthetic RAG, tool events, sink and reset/cleanup. The native AI fixture used five independent trials each time; the external AI tool combination acceptance ran each positive and negative example twice.
- The real LiteLLM 1.102.1 SDK with a synthetic HTTP transport covered success, redirect, rate-limiting and service errors for OpenAI, OpenAI-compatible, NIM and Anthropic. One dispatch per authorization constraint; there was no cloud model traffic or cost.
- Desktop 1440px and mobile 390px had no full-page horizontal overflow. Untrusted report text was not executed as HTML. This is not full accessibility or cross-browser certification.

## Issues Fixed During Testing

1. Implicit tokenizer downloads by model SDKs and NIM retry/fallback behavior: switched to hash-verified bundled assets and a single-dispatch transport.
2. A replay window from results and journal being saved separately: changed to joint transaction commits; unknown outcomes after submission block automatic replay.
3. Calls could still resume with unknown usage: unknown usage is now persisted and further paid-model work is forbidden.
4. White-box path races, symlink/hardlink and mount restrictions: unsafe sources are rejected; Linux uses descriptor path checks and recursive read-only mounts.
5. Fixture cleanup used the same idempotency key as the main operation: setup, execution and cleanup are now separated, ensuring the actual reset and cleanup each run.
6. The Windows fixture launcher could leave child processes behind after exiting: a Job Object now manages the process tree, and the code waits for the actual listening port to close.
7. Dynamic tools omitted empty identity headers; ZAP uses a fixed absolute launch path. Schemathesis examples now use existing case headers, without loosening the unauthorized headers.
8. The retest window was initialized before findings were loaded: options are refreshed when it opens; real-browser verification successfully created a linked retest.
9. Combining external AI tools with the fixture lifecycle: the selected tools are executed and the tool receipt is kept, without silently substituting native HTTP.
10. The Commander's dispatch plan is actually applied (reviewers run in parallel; ordering only determines the arrangement of records and does not affect their individual inputs); the Reporter can only reorder existing finding IDs and cannot fabricate or upgrade evidence.
11. When VIBEAUDIT_DATABASE_URL was set, the API and workspace tests would connect to the shared PostgreSQL and read runs left by other tests: these two test modules now remove that variable before each test and use SQLite under their own tmp_path.
12. The SSR/API contract smoke stopped working under Node 24: the frontend package is marked "type": "module", so virtual modules mounted with .ts/.tsx filenames are loaded as ESM by Node 24; moreover App.tsx's import.meta.env.DEV survives transpileModule (only the Vite build replaces it). The smoke now mounts the transpiled CommonJS as .cjs and applies the same static import.meta.env.* substitution as the Vite build.

## Images and Reproducibility

runtime-images.json stores the image IDs read at provision time; since 2026-12-20 it also records each image's creation time (created), which tells a rebuild from a build-cache hit read from another image store when an ID changes. Tool dependencies were first verified against the actual working images, then rebuilt with the complete Python/npm lockfiles under deploy/worker/locks. The image IDs used in testing and the corresponding reports are in image-validation.json. Since 2026-10-07 the worker Dockerfile requires a digest BASE_IMAGE and adds a base-image label; after rebuilding the worker re-run provision-runtime.py to record the new ID; since 2026-11-27 runtime-images.json records a worker that carries the base-image label. Since 2026-11-27 the tool image installs its Python packages hash-checked (Dockerfile.tools.locked), and semgrep and ZAP are pulled by digest; ZAP's 2.17.0 tag was re-pushed after validation and now names a different image, while image-validation.json still records the validated digest.

Pinned versions and hashes provide traceable inputs and do not guarantee that all CPU architectures produce identical image IDs. The Dockerfile still includes operating system package installation, and the system package sources were not fully time-snapshotted; rebuilding in a different environment requires re-acceptance. All sources, tools, rules, standards and models retain their respective licenses.

## Boundaries of the Demo and Effect Comparison

sample-report.json / .md are exports of an actual local synthetic demo; `scripts/render-sample-report.py` renders the .md from the .json with the report generator, Chinese then English, and a test keeps them in step. It deliberately includes inconclusive entries that lack side-effect observations and is marked incomplete overall; this is an example demonstrating that "passing cannot be faked", not an indication that the engineering flow failed to run to completion.

benchmarks/results-synthetic contains seven groups of six items each — 42 synthetic comparisons in total — used to verify the budget, grouping, recording and metric pipelines. The local AST baseline in results-local actually reads samples; groups without model endpoints are explicitly listed as blocked. Without a manually adjudicated complete ground truth and real model outputs, the official efficacy metrics remain null and no bias-reduction or recall-improvement conclusions are published.

Known limitation: the gold's human_reviewed, reviewers and oracle_evidence are declarative fields, only format-checked (at least two distinct names, a non-empty evidence list), and cannot prove that review actually happened. The runner now provides a blind-review matching interface (the worksheet/apply steps of `python -m vibe_audit.benchmark_matching`): `worksheet` produces a blinded review worksheet without arm or model identity; two named reviewers submit separate adjudication files, gold is backfilled only when their verdicts agree, and disagreements require an explicit third arbiter; `apply` backfills the gold, recomputes the metrics, and writes the matching record and updated dataset. The tool records adjudication declarations only — it cannot prove that review happened; the bundled synthetic gold remains synthetic=true, so the formal efficacy metrics stay null and the backfilled precision enters preview_metrics only. A formal study still requires real humans to perform the review and to retain the reviewers' original records and oracle execution evidence.

Of the 28 top-level records in `real-model-acceptance-2026-10-11.json`, 14 reached stage complete with status incomplete, 10 were blocked (8 whitebox, 2 case design), 4 failed (1 preflight, 1 adjudication, 2 threat modeling) and none had status completed. The 14 runs reaching the end recorded 26 fail and 1 pass outcomes on synthetic fixtures. The receipt lacks top-level gaps, so the exact reasons for all 14 incomplete statuses remain unknown. The generated field dates the original file. Later entries extend to 2026-11-03. These historical runs cannot establish the current version's success rate.

## Capabilities Not Yet Verified or Not Included

- Model quality and efficacy: the 28 real-model runs of the two sections above (Claude Opus 5.5 and Sonnet 5.5 via Bedrock, Gemini 3.8 Flash through an OpenAI-compatible endpoint, Gemma 4, and Nemotron 3 Super and Qwen on a local LM Studio; 14 reached `stage=complete` with `status=incomplete`) accepted the flow on synthetic ranges only and say nothing of the models' quality, detection rate or cost. OpenAI's own API (api.openai.com) and NVIDIA NIM have not yet been accepted on a real model, nor any vendor's quotas; the user's own staging and backend observations are, at the user's decision, left for acceptance after configuration is complete.
- Full semantic analysis of arbitrary repositories/frameworks, unbounded code length, full-site exploration and active fuzzing, and arbitrary browser scripting. The dynamic tools in this version only execute the approved, limited cases.
- All upstream plugins of promptfoo/PyRIT or arbitrary multi-step red-team workflows; this version verifies a fixed, controlled target + fixture/effect protocol.
- Cross-host high-availability deployment, macOS live workers, multi-user SaaS, independent third-party penetration review, or forensic-grade tamper-proof storage.
- Five trials with no observed violations do not mean safety; mock tools and sinks do not prove that real backend authorization is correct. The standards catalog has 462 canonical IDs, which is not the same as having tested all standards.

## Re-running

Windows: run scripts/verify.ps1 after installation; Linux uses scripts/verify-linux.sh. Both start a local backend process and run the SSR/API contract smoke during verification (default port 8002, override with VIBEAUDIT_SMOKE_PORT; on Linux the step is skipped with a notice when node or frontend/node_modules is missing, and the frontend checks are skipped too when frontend/node_modules is missing. The exit status is still 0; the last line names the skipped stages, and it is what tells whether the frontend checks and the smoke ran). Before enabling the real integrations, set the following environment variables; the values must come from your own local provisioning:

```sh
export PYTHONPATH=backend
export VIBEAUDIT_TEST_POSTGRES='postgresql:///vibeaudit_test?host=/var/run/postgresql&user=YOUR_TEST_ROLE'
export VIBEAUDIT_TEST_DATABASE_URL="$VIBEAUDIT_TEST_POSTGRES"
export VIBEAUDIT_DATABASE_URL="$VIBEAUDIT_TEST_POSTGRES"
export VIBEAUDIT_TEST_RUNTIME_CONFIG='/etc/vibeaudit/runtime.json'
export VIBEAUDIT_INTEGRATION_IMAGE='sha256:YOUR_VERIFIED_PYTHON_TOOL_IMAGE'
export VIBEAUDIT_NODE_TOOLS_IMAGE='sha256:YOUR_VERIFIED_NODE_TOOL_IMAGE'
export VIBEAUDIT_ZAP_IMAGE='sha256:YOUR_VERIFIED_ZAP_IMAGE'
export VIBEAUDIT_FIXTURE_IMAGE='sha256:YOUR_VERIFIED_WORKER_IMAGE'
export VIBEAUDIT_TEST_WORKER_IMAGE="$VIBEAUDIT_FIXTURE_IMAGE"
python -m pytest tests/test_tool_runners.py -q
```

verify-linux.sh only writes JUnit receipts when `VIBEAUDIT_JUNIT_XML` is set; run `python scripts/redact-receipts.py` before placing them in docs/. Without PostgreSQL administrator rights, you can use the installed `initdb` and `pg_ctl` to start, as an ordinary user and in a temporary directory, a test instance listening only on a unix socket (for example `-o "-k /tmp/pgsock -p 55432 -c listen_addresses=''"`), then point the URL above at it; the 2026-10-03 Linux receipt was obtained this way. The web fixture tests specify Node 24 via `VIBEAUDIT_TEST_NODE`. The flags required by the other integration tests follow the explicit skip conditions in each tests/test_*.py; the exception is that when VIBEAUDIT_FIXTURE_IMAGE is not set, the fixture protocol tests fall back to the process_test backend and do not show up as skips. For the steps to run the whole tests/ (including the Docker integrations) under an ordinary user account, and for common configuration mistakes such as the runtime profile's work_root needing to be writable, see DOCKER_INTEGRATION_TESTING.md. For complete Linux provisioning, the credential reference, fixtures, scope and database setup, see LINUX_SETUP.md. The environment variables for the browser smoke are in frontend/scripts/browser-smoke.cjs; for SSR specify `node frontend/scripts/contract-smoke.mjs --base-url http://127.0.0.1:8002`. For a different port, substitute your own loopback console.
