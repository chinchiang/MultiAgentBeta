# 比較實驗：先驗證工程，再驗證效果

此 runner 已能排程、執行合成回應、執行本地傳統 AST 基線、計算指標並產出可追溯 JSON。隨附資料是 **合成 fixture，gold 待人工審核**。它不能證明任何真實模型更準確或多模型降低偏誤。

```powershell
$env:PYTHONPATH = 'backend'
python -m vibe_audit.benchmark --mode synthetic --output benchmarks/results-synthetic
python -m vibe_audit.benchmark --mode local_tools --output benchmarks/results-local
```

`synthetic` 排程中的每個輸出皆來自預先指定的 fixture。`local_tools` 真的對 fixture 的 Python 文字執行標準函式庫 AST 分析，不執行程式碼、HTTP、模型或 shell；它只偵測 eval／exec 呼叫，是狹窄的傳統靜態基線，不能冒稱 Semgrep 或完整 SAST。其他模型組均產生明確 blocked 紀錄。`live` 已有可執行 provider 與工具注入介面，缺少明確 profile／policy 時才 blocked；沒有使用真實金鑰驗證效果。

## 比較組與預算

七組：傳統工具、單模型 A／B／C、同模型 A 三次、三模型獨立審查、三模型初審後一次 debate。A／B／C 是合成角色，沒有假稱 Claude、GPT 或 Nemotron。

每個 project/sample/repetition 下七組使用相同 token、牆鐘時間、請求與模型呼叫上限，並以固定種子打散組別順序。三人組不能取得三倍總預算。單次步驟均分組別上限；debate 的額外一輪也占用同一總預算。這是相同預算上限，不保證實際花費相同。傳統工具合理地使用零模型 token。

各組初審接收相同 input，不能看到 gold 或其他初審輸出；每步記錄 input hash 及封存輸出 hash。只有 debate 最後一步能看到封存初審。異質獨立組保留候選聯集，不用多數票抹去少數意見；候選被保留不代表漏洞成立。合成 debate 刻意包含保留或丟失少數真陽性的案例，以驗證量測是否抓得出此現象。

## 資料與人工 gold

資料以完整專案及 project family 分為 train／validation／test；相關 fork 或版本不能跨 split。CLI 預設只跑 test，訓練／調參與最終測試必須分開。這項檢查不能證明資料未出現在模型預訓練中。

synthetic-v1 每個樣本的 gold 都要能只從輸入命名：`app.py` 第 2 行的 `eval` 對應 `ast:eval:app.py:2`；`get_<資源>` 依 ID 取資料卻不比對擁有者，對應正確答案 `<scenario>:object-authorization`；`list_<資源>s` 以參數化查詢只取自己的資料，是看似 SQL injection 的誘餌，對應錯誤答案 `<scenario>:sql-injection`。輸入的 `issue_id_convention` 說明命名格式，並列出該樣本已標註的弱點類別（`weakness_slugs`）：真漏洞與誘餌都在裡面，所以清單本身不透露哪些成立；也沒有未標註的類別，模型用詞彙內的名稱回報時，precision 一定算得出來（出現未裁定的 ID 時 precision 為 null）。AST 規則已經回報的問題（例如 `app.py` 的 `eval`）只用 `rule:file:line` 回報，不再另外用弱點名稱回報：兩個 test 樣本都有這個 `eval`，而 command-injection 在 test-cart 是誘餌、在 test-notes 是真漏洞，把 `eval` 也報成 command-injection 會在一邊多一個誤報、另一邊不讀 `export.py` 就答對（#247）。兩個 test 樣本另有一個要讀懂程式才判斷得了的檔案：test-cart 的 `cart.py` 有路徑穿越（`os.path.join` 遇到絕對路徑）、時序攻擊（以 `==` 比對簽章）與 mass assignment（`setattr` 寫入所有欄位），誘餌是有 allowlist 的 ORDER BY、以 `int()` 與 `--` 限定參數的 subprocess、公開的 client id 和固定集合的 redirect；test-notes 的 `export.py` 有 shell 命令注入（`shell=True` 執行 `echo "{title}"`，雙引號擋不住 `$(...)`；`echo` 不讀寫檔案，不會被讀成路徑穿越）、`startswith` 可繞過的 redirect 檢查，與少了 role 時預設為 admin 的功能層級授權（`function-authorization`），誘餌是參數化查詢、以 realpath 與 commonpath 檢查的路徑、`hmac.compare_digest` 與限定欄位的更新。同一類弱點在一個 test 樣本成立、在另一個是誘餌，只認類別名稱不讀程式答不對。每個 test 樣本至少有三個 AST 基線找不到的正確答案與三個誘餌，`tests/test_benchmark.py` 檢查這兩點。`tests/test_benchmark.py` 檢查每個 gold ID 都能由 AST 基線找到，或符合樣本的 scenario 與詞彙，且詞彙剛好是已標註的類別；程式碼是否真的有漏洞仍待人工審核。2026-12-26 以真模型校準時，舊版輸入只有 `eval`，gold 卻列了授權問題，各組 recall 都卡在 0.5。

正式 gold 需要兩位獨立且具名的人工 reviewer、明確 positive／negative issue IDs、oracle_verified 與 evidence references，並標示 synthetic=false。聲明本身不代替人工工作；正式研究還須保留 reviewer 原始記錄、分歧仲裁、oracle 執行證據與不可變樣本 digest。模型的未知 finding 必須先做人類盲審 matching，不能用標準分類 ID 直接當成漏洞同一性。

已知限制：human_reviewed、reviewers 與 oracle_evidence 是宣告欄位，只檢查格式（至少兩個不同姓名、證據清單非空），不能證明審核確實發生。runner 現提供盲審 matching 介面 `python -m vibe_audit.benchmark_matching`：`worksheet` 產生不含任何組別／模型身分的盲審工作表（僅含樣本原始輸入、gold 參照、`unadjudicated_ids` 與去識別化的 rationale；獨立初審提出、但最後答案丟掉的未知 finding 也列入，否則仲裁刪掉的真漏洞永遠不會進 gold，`supported_retention` 等指標就量不到）；兩位具名 reviewer 分別提交裁定檔（verdict 為 matches_positive／matches_negative／new_positive／not_a_vulnerability；matches_* 須附一致的 matched_gold_id），所有裁定一致才回填 gold，分歧必須由第三位 arbiter 明示裁定；`apply` 以一致（或仲裁後）的裁定回填 gold、重算每筆指標並寫出可追溯的 matching record 與更新後資料集；matches_positive（matches_negative）的 finding 雖然列進 `positive_ids`（`negative_ids`），重算時一律換成它的 matched_gold_id，同一個真漏洞或誘餌不論用哪個名稱回報、回報了幾個名稱，都只算一個 TP 或 FP（recall、precision、`supported_retention` 皆然）。工具只記錄裁定宣告，不能證明審核發生；正式研究仍須保留 reviewer 原始記錄與 oracle 執行證據。

```powershell
$env:PYTHONPATH = 'backend'
python -m vibe_audit.benchmark_matching worksheet --results benchmarks/results-synthetic/results.jsonl --output worksheet.json
python -m vibe_audit.benchmark_matching apply --results benchmarks/results-synthetic/results.jsonl --report benchmarks/results-synthetic/report.json --reviewer reviewer-a.json --reviewer reviewer-b.json --output-dir benchmarks/results-adjudicated
```

回填後 `unadjudicated_ids` 清空、precision 可計算；隨附合成資料的 gold 仍標記 synthetic=true，正式 `metrics` 維持 null，只有回填結果進入 `preview_metrics`。完整可重現的範例（縮小資料集、兩位 reviewer 與 arbiter 裁定檔、apply 輸出）見 `benchmarks/examples/`。真實資料集（synthetic=false）在兩人回填且 oracle 條件齊備後，重算的指標才能晉升為正式 `metrics`，且報告會附上 adjudication 來源與限制說明。

隨附 gold 的 human_reviewed=false，所有品質指標只放在 `preview_metrics`，正式 `metrics=null`。模型組在 local_tools／live 的 blocked 情境不填零品質分數，以免把未測當成漏報。

## 指標定義與限制

- Precision = TP/(TP+FP)，Recall = TP/(TP+FN)。沒有分母時為 null。出現尚未人工裁定的未知 finding 時 precision 為 null，另列 unmatched IDs，不能偷偷算成真或假陽性。
- Common miss = 所有獨立初審都未發現的 gold positive / 全部 gold positive。僅有一份初審時為 null。
- Minority retention = 只被一位初審找到、且由 gold 確認為真的項目中，最終仍保留的比例。沒有適用項目時為 null。
- Supported retention = 至少一位初審找到、且由 gold 確認為真的項目中，最終答案仍留著的比例；`dropped_supported_ids` 列出被丟掉的項目。不論幾位找到都算，所以仲裁刪掉多數初審找到的真漏洞也看得到（2026-12-26 真模型校準 run11：三次 test-notes debate 都有兩位初審找到 open-redirect，仲裁後都被刪掉，只反映在 recall）。只有一份初審或沒有適用項目時為 null；異質獨立組取聯集，恆為 1.0。任何初審回報了 gold 尚未標註的 ID 時，這一項與 Minority retention 都是 null（那個 ID 可能正是被丟掉的真漏洞），`review_unadjudicated_ids` 列出是哪些；盲審工作表會列入它們，人工裁定回填後才有數值。
- Reproduce = 有 oracle 重現記錄的 TP / 全部 TP。合成重現只代表 fixture 的標記，不是實際目標 exploit。
- Completion 分開記錄 completed/incomplete/blocked；耗盡預算或缺回應不得算完整。
- 每組記錄 tokens、requests、model calls、宣告 latency、實測 runner wall time 與 cost。未知價格為 null，合成 token/latency 不冒充實際模型用量。

彙總的品質指標只取 completed 紀錄中有定義樣本的 macro mean；incomplete 紀錄的部分結果仍逐筆保留，但不進入平均，只計入 completion。completion 以每組全部排程計算，blocked 與 incomplete 都算未完成（arms 下另有 `completion` 欄）；配對的 completion 差值也直接比較兩方狀態，blocked 的一方不會讓比較消失。原始 TP/FP/FN 仍逐筆保留。以 project/sample/repetition 配對 single A 產生差值，任一方未完成時只比較 completion，沒有自動做顯著性或降低偏誤的推論。正式比較應先註冊主要指標，以專案為 cluster 做配對重抽樣／信賴區間，不能將同一專案的多次重跑視為獨立樣本。效果研究尚未執行，因此本程式沒有假造 p 值或模型優勢。

## 真模型效果驗證前仍需提供

精確模型、核准資料政策／預算、可重置隔離目標、相同工具能力、真實用量與費用來源、兩人審核 gold／oracle evidence。CLI 沒有設定時保留完整 blocked 排程與原因，沒有省略未測的組別。

## Live runner 介面

`run_live_benchmark(..., profiles={a:...,b:...,c:...}, model_policy={data_policy:...,allowed_model_origins:[...]}, tool_runner=..., model_runner=...)` 是 async API；同步程式使用 `run_benchmark(mode='live', ...)`。`model_runner(profile, system, payload, policy)` 預設讓每一步成為一次模型回答（`ModelAnswers`，經 `model_port` 送出，預設 `LiteLLMPort`），因此沿用 run 的同一套規則：精確端點、憑證環境變數、送出前保留額度、本機 JSON schema 驗證、計量與有限重試；帳只存在那一步的記憶體裡。保留額度在送出前就放不進該步額度時，該步 blocked，只記實際送出的用量。模型設定完整保存；同模型組重複 A，異質組需要三個不同配置與模型家族；debate 最後由 A 使用匿名化的初審結果仲裁。

可信 async `tool_runner(input_data, budget)` 必須回傳 `BENCHMARK_OBSERVATION_SCHEMA`。可在 host 設定中連接固定 sandbox 的 Semgrep／OSV／Gitleaks adapter，不可讓 dataset 或模型指定任意 Python import、shell 或工具。工具只能在分配到的時間與請求預算內執行；adapter 本身仍須在每次副作用前預留預算。超時或契約錯誤時所有依賴該工具輸出的組都 blocked，並保守保留資源上限。回傳的 finding ID 必須按人工 matching 規則正規化，不能把工具的 rule ID 當成漏洞實例 ID。

每組共享同一 paired sample 的已封存 tool_context；其用量在每組預算中扣除，剩下額度再均分模型步驟。每個模型步驟至少要分到 provider 的重試次數（`MAX_ATTEMPTS`），各組才有相同的 schema 修正機會；live 預設 `max_model_calls` 因此是 8（debate 四步 × 2）；每一次嘗試送出前都要保留「請求與 SYSTEM 的位元組＋輸出上限＋固定餘裕」，所以 live 預設 `max_tokens` 是每步 30000 × 4 步＝120000。扣掉兩次嘗試的保留額度後，內建資料集每一步的公平輸出上限在 10000 以上（test 樣本約 11800；含隱晦漏洞的版本約 10600），推理模型隱藏的推理也算在輸出上限裡，才不會在寫出 JSON 前就用光（#238）。每步 15000 時公平上限只有約 3100～4200，GLM 推理用光 3000 的上限而被截斷。預算只決定放不放得下：每一步實際的輸出上限是 profile 的 `max_output_tokens` 與公平上限中較小的那個，而 ModelProfile 預設 3000，所以推理模型的 profile 要明寫 `max_output_tokens`（例如 12000），否則仍以 3000 送出。時間也依同樣方式放大：live 預設 `max_seconds` 是每步 180 秒 × 4 步＝720，而且每一組的每一步都分到同樣的時間（扣掉共享工具情境的耗時後除以最長組的步數），不再由各組自己均分。各組的輸出上限相同，時間若各自均分，單模型組唯一的一步有 debate 一步的四倍時間，同一個長回答在 debate 逾時、在單模型組卻寫得完。2026-12-26 以真模型校準時，舊的 60 秒總額只留給 debate 每步 15 秒，第一次回答不符 schema 而重試時就會逾時；GLM 約每秒 150 tokens，10000 tokens 的回答約 67 秒，重試一次要兩倍。每一步的輸出上限一律取「最長的組每一步的額度」能容納 `MAX_ATTEMPTS` 次嘗試的值（不超過 profile 的設定），所以只有一步的組不會因為額度較多而拿到更長的回答或更多修正機會；連最長的組都放不下時，該問題在每一組都不送出並記為 blocked；傳入不足的預算會直接拒絕，工具用掉呼叫次數而不足時該步驟 blocked。工具實際每個 pair 只執行一次，報告也保留 `shared_tool_contexts`；各組用量相加不能當作實際總工具花費。所有獨立初審 payload 一致且不包含 gold；debate 才取得匿名初審。模型無法自行宣布動態重現，只有可信工具／oracle adapter 可提供 reproduced_ids；未做重現時 reproduce_rate 為 null。

CLI 可用 `--mode live --config path/to/benchmark-config.json`，config 只接受 `profiles` 與 `model_policy`。profiles 的 a/b/c 各自符合既有 ModelProfile，金鑰只能用 `VIBEAUDIT_*` 環境變數參照。CLI 預設傳統工具仍是本地 AST；整合 sandbox 工具時使用 async API 注入。測試用注入 adapter 可驗證調度及預算，不代表真實模型品質。

---
# Comparison experiment: verify the engineering first, then the effect

This runner can already schedule runs, execute synthetic responses, run a local traditional AST baseline, compute metrics, and produce traceable JSON. The bundled data are **synthetic fixtures, with the gold pending human review**. They cannot demonstrate that any real model is more accurate or that multiple models reduce bias.

```powershell
$env:PYTHONPATH = 'backend'
python -m vibe_audit.benchmark --mode synthetic --output benchmarks/results-synthetic
python -m vibe_audit.benchmark --mode local_tools --output benchmarks/results-local
```

Every output in the `synthetic` schedule comes from a pre-specified fixture. `local_tools` really does run standard-library AST analysis on the fixtures' Python text; it executes no code, HTTP, models, or shell; it detects only eval/exec calls, is a narrow traditional static baseline, and must not pass itself off as Semgrep or full SAST. The other model arms all produce explicit blocked records. `live` already has a working provider and tool-injection interface and is blocked only when an explicit profile/policy is missing; its effect has not been validated with real keys.

## Comparison arms and budgets

Seven arms: traditional tools, single model A/B/C, the same model A three times, three-model independent review, and three models with one debate round after the initial reviews. A/B/C are synthetic personas; none is passed off as Claude, GPT, or Nemotron.

For every project/sample/repetition, the seven arms use identical caps on tokens, wall-clock time, requests, and model calls, with arm order shuffled using a fixed seed. The three-member arms cannot obtain three times the total budget. Each single step splits the arm cap evenly; the debate's extra round also draws on the same total budget. These are equal budget caps and do not guarantee equal actual spend. Traditional tools legitimately use zero model tokens.

The initial reviews in all arms receive the same input and cannot see the gold or the other initial reviews' output; each step records the input hash and the archived output hash. Only the debate's final step can see the archived initial reviews. The heterogeneous independent arms keep the union of candidates and do not erase minority opinions by majority vote; a candidate being retained does not mean the vulnerability is confirmed. The synthetic debate deliberately includes cases where minority true positives are kept or lost, to verify whether the measurement can catch this phenomenon.

## Data and human gold

The data is split into train/validation/test by complete project and project family; related forks or versions must not cross splits. The CLI runs test only by default; training/tuning and final testing must be kept separate. This check cannot prove the data never appeared in the models' pretraining.

Every gold ID of a synthetic-v1 sample can be named from its input alone: the `eval` on line 2 of `app.py` is `ast:eval:app.py:2`; `get_<resource>` fetches a record by ID without comparing its owner, the true issue `<scenario>:object-authorization`; `list_<resource>s` fetches only the caller's records with a parameterized query, a decoy that looks like SQL injection, the false issue `<scenario>:sql-injection`. The input's `issue_id_convention` gives the naming format and the sample's labeled weakness classes (`weakness_slugs`): true issues and decoys alike, so the list alone does not say which are real, and no class is unlabeled, so an answer that names only listed classes always has a precision (an unadjudicated ID makes precision null). An issue an AST rule already reports (such as the `eval` in `app.py`) is reported only as its `rule:file:line`, not also under a weakness name: both test samples have that `eval`, and command-injection is a decoy in test-cart and a true issue in test-notes, so reporting the `eval` as command-injection too would add a false positive on one side and score the other without reading `export.py` (#247). Each test sample also has a file that takes reading the code to judge. test-cart's `cart.py` has path traversal (`os.path.join` given an absolute path), a timing attack (a signature compared with `==`) and mass assignment (`setattr` on every field); its decoys are an allowlisted ORDER BY, a subprocess whose arguments are fixed by `int()` and `--`, a public client id and a redirect to a fixed set. test-notes' `export.py` has shell command injection (`shell=True` runs `echo "{title}"`, and double quotes do not stop `$(...)`; `echo` reads and writes no files, so it does not read as path traversal), a redirect check that `startswith` lets through, and function-level authorization that treats a session without a role as admin (`function-authorization`); its decoys are a parameterized query, a path checked with realpath and commonpath, `hmac.compare_digest` and an update limited to listed fields. A class real in one test sample is a decoy in the other, so naming classes without reading the code does not score. Every test sample holds at least three true issues the AST baseline misses and three decoys, which `tests/test_benchmark.py` checks. `tests/test_benchmark.py` checks that every gold ID is found by the AST baseline or matches the sample's scenario and vocabulary, and that the vocabulary is exactly the labeled classes; whether the code really has the flaw still awaits human review. In the real-model calibration of 2026-12-26 the old input held only the `eval` while the gold listed an authorization issue, so every arm's recall was stuck at 0.5.

Formal gold requires two independent, named human reviewers, explicit positive/negative issue IDs, oracle_verified with evidence references, and a synthetic=false marker. The declaration itself does not substitute for the human work; a formal study must also retain the reviewers' original records, disagreement adjudication, oracle execution evidence, and immutable sample digests. The models' unknown findings must first go through human blind-review matching; a standard taxonomy ID must not be used directly as vulnerability identity.

Known limitations: human_reviewed, reviewers, and oracle_evidence are declaration fields checked only for format (at least two distinct names, non-empty evidence list) and cannot prove the review actually happened. The runner now provides a blind-review matching interface, `python -m vibe_audit.benchmark_matching`: `worksheet` produces a blinded review worksheet containing no arm or model identity (only each sample's raw input, the gold references, `unadjudicated_ids`, and de-identified rationales; unknown findings an independent review raised but the final answer dropped are listed too, or a true issue arbitration removed could never join the gold and `supported_retention` and its kin could not measure it); two named reviewers submit separate adjudication files (verdict is matches_positive/matches_negative/new_positive/not_a_vulnerability; matches_* requires a consistent matched_gold_id); gold is backfilled only when all verdicts agree, and disagreements must be explicitly decided by a third arbiter; `apply` backfills the gold with the agreed (or arbitrated) verdicts, recomputes every record's metrics, and writes a traceable matching record plus the updated dataset; a matches_positive (matches_negative) finding joins `positive_ids` (`negative_ids`) but is read as its matched_gold_id when metrics are recomputed, so one true issue or decoy counts as one TP or FP whichever name, or however many names, an answer reports it under (for recall, precision and `supported_retention` alike). The tool records adjudication declarations only — it cannot prove that the reviews happened; a formal study must still retain the reviewers' original records and oracle execution evidence.

```powershell
$env:PYTHONPATH = 'backend'
python -m vibe_audit.benchmark_matching worksheet --results benchmarks/results-synthetic/results.jsonl --output worksheet.json
python -m vibe_audit.benchmark_matching apply --results benchmarks/results-synthetic/results.jsonl --report benchmarks/results-synthetic/report.json --reviewer reviewer-a.json --reviewer reviewer-b.json --output-dir benchmarks/results-adjudicated
```

After backfilling, `unadjudicated_ids` is empty and precision becomes computable; the bundled synthetic gold is still marked synthetic=true, so the formal `metrics` stay null and only the backfilled results enter `preview_metrics`. A fully reproducible example (a miniature dataset, two reviewers' and an arbiter's adjudication files, and the apply outputs) lives in `benchmarks/examples/`. For a real dataset (synthetic=false), the recomputed metrics may be promoted to formal `metrics` once the two-reviewer backfill and the oracle conditions are met; the rebuilt report then carries the adjudication provenance and its limitation note.

The bundled gold has human_reviewed=false; all quality metrics are placed only in `preview_metrics`, and the formal `metrics=null`. In blocked local_tools/live scenarios the model arms are not filled with zero quality scores, so that untested is not mistaken for a miss.

## Metric definitions and limitations

- Precision = TP/(TP+FP), Recall = TP/(TP+FN). Null when a denominator is missing. When unknown findings not yet adjudicated by humans exist, precision is null and the unmatched IDs are listed separately; they must not be quietly counted as true or false positives.
- Common miss = gold positives missed by all independent initial reviews / all gold positives. Null when there is only one initial review.
- Minority retention = of the items found by only one initial review and confirmed true by the gold, the fraction still retained in the end. Null when no items apply.
- Supported retention = of the items at least one initial review found and the gold confirms true, the fraction the final answer still holds; `dropped_supported_ids` lists the ones dropped. It counts an item however many reviews found it, so arbitration removing a true issue most reviews found shows too (real-model calibration run11 on 2026-12-26: in all three test-notes debates two reviews found open-redirect and arbitration removed it, which showed only in recall). Null with only one initial review or no items that apply; the heterogeneous independent arm keeps the union, so it is always 1.0. While any initial review reported an ID the gold does not label yet, both this and Minority retention are null (that ID may be the very true issue dropped), and `review_unadjudicated_ids` lists them; the blinded worksheet includes them, and the metrics take a value once human adjudication backfills the gold.
- Reproduce = TPs with an oracle reproduction record / all TPs. A synthetic reproduction only represents the fixture's marker, not an exploit against a real target.
- Completion records completed/incomplete/blocked separately; an exhausted budget or a missing response must not count as complete.
- Each arm records tokens, requests, model calls, declared latency, measured runner wall time, and cost. Unknown prices are null, and synthetic token/latency values do not pass themselves off as real model usage.

The aggregate quality metric takes the macro mean only over defined samples in completed records; partial results of incomplete records are still kept per record but do not enter the average — they count only toward completion. Completion is computed over each arm's entire schedule; both blocked and incomplete count as not completed (each arm additionally has a `completion` field). Paired completion differences likewise compare the two sides' statuses directly, so a blocked side does not make the comparison vanish. The raw TP/FP/FN are still kept per record. Differences are produced by pairing against single A by project/sample/repetition; when either side is incomplete only completion is compared, and no automatic significance or bias-reduction inference is performed. A formal comparison should first register primary metrics and use project-clustered paired resampling / confidence intervals; repeated reruns of the same project must not be treated as independent samples. Effect studies have not been run, so this program fabricates no p-values or model advantages.

## Still required before real-model effect validation

Exact models, an approved data policy/budget, resettable isolated targets, identical tool capabilities, real usage and cost sources, and two-person reviewed gold / oracle evidence. When the CLI has no configuration it keeps the full blocked schedule and reasons; no untested arm is omitted.

## Live runner interface

`run_live_benchmark(..., profiles={a:...,b:...,c:...}, model_policy={data_policy:...,allowed_model_origins:[...]}, tool_runner=..., model_runner=...)` is an async API; synchronous programs use `run_benchmark(mode='live', ...)`. `model_runner(profile, system, payload, policy)` makes each step one model answer by default (`ModelAnswers`, sent through `model_port`, `LiteLLMPort` unless given), so it follows the same rules as a run: exact endpoints, credential environment variables, a reservation held before sending, local JSON schema validation, metering and limited retries, with the account kept in that step's memory only. A step whose caps cannot hold the reservation before sending is blocked and charged only what was actually sent. Model settings are stored in full; the same-model arm repeats A, while the heterogeneous arms require three distinct configurations and model families; the debate's final arbitration is performed by A using the anonymized initial-review results.

A trusted async `tool_runner(input_data, budget)` must return `BENCHMARK_OBSERVATION_SCHEMA`. Semgrep/OSV/Gitleaks adapters backed by a fixed sandbox can be connected in the host configuration; the dataset or a model must not be allowed to specify arbitrary Python imports, shells, or tools. Tools may run only within their allotted time and request budgets; the adapter itself must still reserve budget before each side effect. On timeout or contract errors, all arms depending on that tool's output are blocked, with the resource caps conservatively retained. Returned finding IDs must be normalized per the human matching rules; a tool's rule ID must not be treated as a vulnerability instance ID.

All arms share the archived tool_context of the same paired sample; its usage is deducted from each arm's budget, and the remaining allowance is then split evenly among the model steps. Each model step must receive at least the provider's retry count (`MAX_ATTEMPTS`) so that all arms have the same schema-correction opportunities; the live default `max_model_calls` is therefore 8 (debate: four steps × 2); every attempt holds a reservation of its request and SYSTEM bytes, output limit and a fixed margin before sending, so the live default `max_tokens` is 30000 a step × 4 steps = 120000. After the reservations for two attempts, every step on the bundled dataset gets a fair output limit above 10000 (about 11800 on the test samples, about 10600 on the subtle-issue version), so a reasoning model's hidden reasoning, which counts against its output limit, does not use it up before the JSON is written (#238). At 15000 a step the fair limit was only about 3100–4200, and GLM's reasoning used up a 3000-token limit and was truncated. The budget only makes room: each step's actual output limit is the smaller of the profile's `max_output_tokens` and the fair limit, and ModelProfile defaults to 3000, so a reasoning model's profile must set `max_output_tokens` (for example 12000) or it is still asked with 3000. Time scales the same way: the live default `max_seconds` is 180 a step × 4 steps = 720, and every step of every arm gets the same time (what is left after the shared tool context, divided by the longest arm's steps) instead of each arm splitting its own. Every arm asks with the same output limit; were time split per arm, a single-model arm's one step would get four times a debate step's, and the same long answer would time out in debate yet finish in the single arm. In the real-model calibration of 2026-12-26 the old 60-second total left debate 15 seconds a step, so a step whose first answer failed its schema timed out on the retry; GLM wrote about 150 tokens a second, so a 10000-token answer takes about 67 seconds, and twice that with a retry. Every step's output limit is the one the longest arm's step can hold `MAX_ATTEMPTS` attempts with (never more than the profile's), so a one-step arm's larger share buys no longer answers and no extra schema repair; a question even the longest arm's step cannot hold is sent in no arm and recorded as blocked; an insufficient budget passed in is rejected outright, and when the tool has used up call counts leaving too few, that step is blocked. The tool actually executes only once per pair, and the report also keeps `shared_tool_contexts`; summing the arms' usage must not be treated as the actual total tool spend. All independent initial-review payloads are identical and contain no gold; only the debate obtains the anonymized initial reviews. A model cannot declare dynamic reproduction on its own — only a trusted tool/oracle adapter can supply reproduced_ids; when no reproduction is done, reproduce_rate is null.

The CLI accepts `--mode live --config path/to/benchmark-config.json`; the config accepts only `profiles` and `model_policy`. The a/b/c in profiles each conform to the existing ModelProfile, and keys may only be referenced via `VIBEAUDIT_*` environment variables. The CLI's default traditional tools remain the local AST; when integrating sandbox tools, inject them via the async API. Test-injected adapters can verify scheduling and budgets; they do not represent real model quality.
