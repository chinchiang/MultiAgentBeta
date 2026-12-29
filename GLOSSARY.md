# Vibe Audit 用語 — 0.2.3

這份用語表收錄本專案特有的概念，讓程式、文件與討論用同一套詞。一般的程式設計概念不收；用語碰到時再加。

## 評估

**評估（run）**：
操作者對一個目標發起的一次資安評估：依序走過七個階段，每個階段結束時由程式閘門判定能否繼續，最後產出發現、證據與報告。live 評估會送出真模型呼叫與送往目標的請求；示範評估用合成審查與程序內的 fixture。
程式裡：`workflow.py` 的 LangGraph 圖；store 裡的 run，API 是 `/api/runs`。
_避免_：scan、job（job 是評估裡一個案例的一次執行）、校準輪次（那是 benchmark 的一次執行）

## 模型回答

**模型回答（model answer）**：
某個 Agent 對一個問題得到的一份已驗證輸出，連同它的全部代價：送出前預扣的保留額度、計量、一次有界的重試與代答。一次模型回答可能包含不只一次模型呼叫。模型回答管付費與驗證；角色由誰回答、續跑時答案留不留，歸階段答案管。
程式裡：`answers.py` 的 `ModelAnswers`。
_避免_：模型呼叫、generation

**階段答案（stage answer）**：
某個階段為一個角色取得的模型回答，通過這個階段的檢查之後才保留，續跑時問同一個問題就沿用、不再付費，並重跑檢查。審查員的回答不保留，續跑以已封存的審查為準。什麼情況會移除保留的答案、取消算不算失敗，見 `StageAnswers.answer` 的 docstring。
程式裡：`stage_answers.py` 的 `StageAnswers`；答案保留在 run 的 `model_outputs`，回答的角色與 Agent 是一個 `Seat`。
_避免_：stage output、cached answer

**保留額度（reservation）**：
送出一次模型呼叫前，從 run 的 token 預算預扣的估計額度（以 token 計，不以位元組計），回答結束時結清。它不是 run 的預算本身，也不是 lease 的保留帳本。重試、取消與用量不明時怎麼結清，見 `docs/ARCHITECTURE.md` 的「工具與 AI 邊界」。
程式裡：`ModelAnswers.reserve`。
_避免_：預扣、hold

**代答（fallback answer）**：
主要 Agent 拒答、輸出被截斷，或每次嘗試都沒有回答（`empty_response`）時，由操作者設定的備援 Agent 回答同一個問題。這份回答仍放在原 Agent 的位置，並標明實際作答的備援 Agent。備援跟著實際作答的 Agent 走：commander 代替別的角色作答時（例如沒有專職 challenger），由列了 commander 的備援代答。它不是重試：重試是同一個 Agent 再問一次。
程式裡：`ModelAnswers.answer_or_fallback`；實際作答的備援 Agent 記在 `answered_by`。
_避免_：備援呼叫、替代回答

## 送往目標的請求

**請求規則（request rule）**：
決定一個送往目標的請求能長什麼樣、能不能送出的規則：方法與路徑、header、身分、本文、會不會改變狀態，各自依這一步的來源而定。
程式裡：`request_rules.py`。
_避免_：scope（已指執行範圍）、政策（policy 另指各階段的閘門）

**請求計畫（request plan）**：
案例封存時一起寫進去的逐步請求清單，涵蓋案例本身、它的正向控制與引擎在前後加的 fixture 生命週期。它跟案例一起由雜湊與操作者的核准涵蓋，封存之後送出的每個請求都必須是其中一步。
程式裡：案例的 `request_plan`，由 `request_rules.plan_case` 產生。
_避免_：steps（operator 案例的欄位名）、`allowed_requests`（那是執行範圍的欄位；請求計畫出現之前封存的舊案例，也用同名欄位記它的生命週期）

**來源（source）**：
請求計畫裡一步請求是誰寫的：模型、操作者，或引擎。只有列在操作者自己案例清單、而且不是模型寫的案例才算操作者的，其餘都是引擎的；模型寫的步驟受最嚴的請求規則約束。
程式裡：每一步的 `source`，由 `request_rules._source` 判定。
_避免_：designed_by（案例的欄位，不等於每一步的來源）、作者、provenance（另指觀測的 `provenance` 欄位，以及發行的建置來源證明）

**執行範圍（run scope）**：
操作者為一次 run 允許的方法與確切路徑清單，每一項還可以註明模型寫的請求能不能帶本文、能用哪些 header 值。它只是外框：每一步請求都必須在裡面，哪一步能送、以什麼身分送，由請求計畫決定。
程式裡：manifest 的 `allowed_requests`，每一項可帶 `model_body`（模型寫的請求能不能帶本文）與 `model_headers`（能用哪些 header 值）。
_避免_：allowlist、白名單

**封存（seal）**：
把一個物件（案例、威脅模型）除了 `hash` 以外的所有欄位算成雜湊，寫進它的 `hash`，從此固定：之後改了任何欄位，雜湊就對不上，閘門會拒絕。案例封存時也綁定 run 的原始碼摘要與威脅模型雜湊，操作者核准的就是封存後的案例。審查的封存較寬鬆：記下審查依據的原始碼摘要（`input_hash`）之後不再修改，但不寫 `hash`。
程式裡：`policy.sealed()`；案例在 `case_design.py` 的 `seal_cases` 封存，審查在 `whitebox.py` 的 `sealed_review` 封存。
_避免_：凍結（freeze 另指威脅模型與參考資料在黑箱階段前固定）

**正向控制（positive control）**：
案例送出前先發的 GET 請求，預期 2xx 狀態碼並包含指定文字，用來確立案例要找的敏感 fixture 或禁止的 canary 確實存在。少了它，「回應裡沒看到 canary」不能當作證據。
程式裡：案例 `preconditions` 裡的物件項目；字串項目只是尚未驗證的要求，不算正向控制。
_避免_：前置條件（`preconditions` 也收字串項目，不全是正向控制）

**fixture 生命週期（fixture lifecycle）**：
引擎在 fixture 案例前後加上的請求，例如重設 fixture、重設 session、安裝 effect collector，以及登入與登出的序列。它們是請求計畫裡來源為引擎的步驟，跟案例一起封存與核准。
程式裡：`fixture_protocol.fixture_lifecycle()`。
_避免_：cleanup（案例的清理欄位，只是生命週期的一部分）

## 控制台

**進度串流（progress feed）**：
一個 run 已持久化的事件，依 seq 交給跟隨者，並判斷 run 何時不會再有新事件：已結束、已刪除，或狀態為 running／cancelling 且讀取前後都沒有嘗試持有。created 會繼續等候。首次訂閱、收到提交或嘗試結束通知，以及等候心跳逾時時，都會讀取；SSE（`GET /api/runs/{id}/events`）只是傳送方式。
程式裡：`progress.py` 的 `ProgressFeed`。
_避免_：事件輪詢、SSE 迴圈

## 比較基準（benchmark）

**校準輪次（calibration round）**：
benchmark 的一次執行：用固定的資料集、split、seed 與重複次數，讓每個組別把每個樣本各答一遍，再以資料集的 gold 計分。用途是校準預算、資料集與模型組合，不是評估某個目標；它不屬於任何評估 run。既有的輪次名稱（run6～run23）與欄位名 `benchmark_calibration_runs` 是識別碼，維持原樣；只有敘述文字才叫校準輪次。
程式裡：`benchmark.py` 的 `run_live_benchmark()`（live）與 `run_benchmark()`（synthetic、local_tools）；已記錄的輪次在 real-model-acceptance-2026-10-11.json 的 `benchmark_calibration_runs`。
_避免_：run（評估的 run）、benchmark run、校準 run

**組別（arm）**：
校準輪次裡回答樣本的一種方式，共七種：traditional（只用工具，預設是內建的 AST）、single_a／single_b／single_c（單一模型）、same_model_repeat（a 獨立回答三次）、heterogeneous_independent（a、b、c 各答一次，取聯集），以及 debate（a、b、c 初審後由 a 仲裁）。同一輪的每個組別，拿到相同的樣本、工具情境與每個工作的預算。
程式裡：`benchmark.py` 的 `ARMS` 與 `arm_steps()`。
_避免_：比較組、比較臂、strategy

**gold**：
資料集為每個樣本標註的答案：`positive_ids` 是真的漏洞，`negative_ids` 是誘餌。校準輪次以它計分：回報 positive 算命中，回報誘餌算誤報；gold 沒有標註的 ID 要等盲審裁定，裁定前那筆紀錄沒有 precision。
程式裡：樣本的 `gold`；正式 gold 要符合的條件見 `benchmarks/README.md`。
_避免_：ground truth、標準答案、answer key

**誘餌（decoy）**：
gold 標成 negative 的位置：看起來像漏洞、其實不是，用來量模型會不會誤報。
程式裡：`gold.negative_ids`。
_避免_：單獨寫 negative（只是欄位名）、陷阱、誤報（誤報是回報誘餌的結果，不是誘餌本身）

## 發行

**建置來源證明（build provenance）**：
證明一個發行檔是由這個 repo 的 release workflow、從哪個 commit 與 tag 建置出來的紀錄。GitHub Actions 以 Sigstore 簽署，任何人都能用 `gh attestation verify` 核對；它證明的是檔案從哪裡建出來，不證明檔案裡的程式安全。
程式裡：`.github/workflows/release.yml` 的 `actions/attest-build-provenance` 步驟，對象是 zip、發行 SBOM、amd64 與 arm64 的工具映像 SBOM，以及 `SHA256SUMS`。
_避免_：單獨寫 provenance（另指觀測的 `provenance` 欄位，記錄是哪個 harness 收集器產生的，例如 `adapter.http`，只有受信任的才被 oracle 採計）、簽章（簽的是這份證明，不是檔案本身）

---

# Vibe Audit glossary — 0.2.3

This glossary holds the concepts specific to this project, so the code, the documents and discussion use the same words. General programming concepts stay out; terms are added as they come up.

## Assessments

**Run**:
One security assessment the operator starts against a target: it goes through the seven stages in order, a code gate deciding at the end of each whether it may continue, and ends with findings, evidence and a report. A live run sends real model calls and requests to the target; a demo run uses synthetic reviews and in-process fixtures.
In the code: the LangGraph graph in `workflow.py`; a run in the store, with the API at `/api/runs`.
_Avoid_: scan, job (one execution of one case within a run), calibration round (one execution of the benchmark)

## Model answers

**Model answer**:
One validated output an Agent obtains for one question, with everything it cost: the reservation held before sending, the metering, one bounded retry and a fallback answer. One model answer can take more than one model call. The model answer pays for and validates; who answers a role and whether a resumed stage keeps the answer is the stage answer's concern.
In the code: `ModelAnswers` in `answers.py`.
_Avoid_: model call, generation

**Stage answer**:
The model answer a stage obtains for one role, kept only once it passes that stage's checks and reused, unpaid and checked again, when a resumed stage asks the same question. Reviewers' answers are never kept: a resume goes by the sealed reviews. When a kept answer is removed, and why a cancellation is no failure, is in the docstring of `StageAnswers.answer`.
In the code: `StageAnswers` in `stage_answers.py`; the answers are kept in the run's `model_outputs`, and the role with its Agent is a `Seat`.
_Avoid_: stage output, cached answer

**Reservation**:
The estimate, in tokens rather than bytes, held against a run's token budget before one model call is sent, settled when the answer ends. It is neither the run's budget itself nor the lease's reservation ledger. How it settles on a retry, a cancellation or unknown usage is in "Tool and AI boundaries" in `docs/ARCHITECTURE.md`.
In the code: `ModelAnswers.reserve`.
_Avoid_: hold, pre-charge

**Fallback answer**:
The answer the operator's fallback Agent gives to the same question when the primary Agent refuses, is truncated, or gives no answer on any attempt (`empty_response`). It stays in the primary Agent's place and names the fallback Agent that actually answered. The fallback follows the Agent that actually answers: when the commander answers in another role's place (with no dedicated challenger, say), the fallback that lists the commander answers. It is not a retry: a retry asks the same Agent again.
In the code: `ModelAnswers.answer_or_fallback`; the fallback Agent that answered is recorded in `answered_by`.
_Avoid_: backup call, substitute answer

## Requests to the target

**Request rule**:
A rule deciding what a request to the target may look like and whether it may be sent: its method and path, headers, identity, body and whether it changes state, each judged by the source of the step.
In the code: `request_rules.py`.
_Avoid_: scope (that is the run scope), policy (the stages' gates)

**Request plan**:
The step-by-step list of requests sealed into a case: its own request, its positive controls and the fixture lifecycle the engine adds around them. The case hash and the operator's approval cover it with the case, and after sealing every request sent must be one of its steps.
In the code: a case's `request_plan`, built by `request_rules.plan_case`.
_Avoid_: steps (an operator case's field), `allowed_requests` (the run scope's field; a case sealed before request plans existed also kept its lifecycle in a field of that name)

**Source**:
Who wrote one step of a request plan: the model, the operator or the engine. Only a case on the operator's own case list that the model did not write is the operator's, every other is the engine's; a step the model wrote is held to the strictest request rules.
In the code: each step's `source`, decided by `request_rules._source`.
_Avoid_: designed_by (a case's field, not each step's source), author, provenance (an observation's `provenance` field, and a release's build provenance)

**Run scope**:
The methods and exact paths the operator allows for one run, each of which may also say whether a model-written request may carry a body and which header values it may use. It is only the outer bound: every request step must be inside it, and which step may be sent, as which identity, the request plan decides.
In the code: the manifest's `allowed_requests`, each entry of which may carry `model_body` (whether a model-written request may carry a body) and `model_headers` (which header values it may use).
_Avoid_: allowlist, whitelist

**Seal**:
Hash every field of an object (a case, a threat model) except `hash` and write the result into its `hash`, which fixes it: once any field changes the hash no longer matches and the gates refuse it. A sealed case is also bound to the run's source digest and threat model hash, and the sealed case is what the operator approves. Sealing a review is looser: it records the source digest the review was based on (`input_hash`) and is not changed afterwards, but carries no `hash`.
In the code: `policy.sealed()`; cases are sealed in `seal_cases` in `case_design.py`, reviews in `sealed_review` in `whitebox.py`.
_Avoid_: freeze (the threat model and reference data are frozen before the black-box stage)

**Positive control**:
A GET request sent before the case, expecting a 2xx status and given text, that establishes the sensitive fixture or forbidden canary the case looks for really exists. Without it, "no canary in the response" is no evidence.
In the code: the object entries of a case's `preconditions`; a string entry is an unverified requirement, not a positive control.
_Avoid_: precondition (`preconditions` also holds string entries, which are not positive controls)

**Fixture lifecycle**:
The requests the engine adds around a fixture case, such as resetting the fixture, resetting the session, instrumenting an effect collector, and a login and logout sequence. They are the request plan's steps whose source is the engine, sealed and approved with the case.
In the code: `fixture_protocol.fixture_lifecycle()`.
_Avoid_: cleanup (the case's cleanup field, only one part of the lifecycle)

## Console

**Progress feed**:
A run's stored events handed to a follower in seq order, together with the moment the run will have no more: it settled, it was removed, or it is running or cancelling and no attempt holds it before or after the read. A created run stays subscribed. The feed reads on subscription, on commit or attempt-end notifications, and on heartbeat timeout; SSE (`GET /api/runs/{id}/events`) is only how it is delivered.
In the code: `ProgressFeed` in `progress.py`.
_Avoid_: event polling, SSE loop

## Benchmark

**Calibration round**:
One execution of the benchmark: every arm answers every sample of a fixed dataset, split, seed and repetition count, scored against the dataset's gold. It calibrates the budget, the dataset and the model combination rather than assessing a target, and belongs to no assessment run. The existing round names (run6 to run23) and the field name `benchmark_calibration_runs` are identifiers and stay as they are; only prose calls it a calibration round.
In the code: `run_live_benchmark()` (live) and `run_benchmark()` (synthetic, local_tools) in `benchmark.py`; recorded rounds are in `benchmark_calibration_runs` of real-model-acceptance-2026-10-11.json.
_Avoid_: run (an assessment's run), benchmark run, calibration run

**Arm**:
One way of answering a calibration round's samples, of seven: traditional (the tool only, by default the built-in AST), single_a/single_b/single_c (one model), same_model_repeat (a answers independently three times), heterogeneous_independent (a, b and c answer once each, taking the union), and debate (a, b and c review first, then a arbitrates). Every arm of one round gets the same samples, tool context and per-job budget.
In the code: `ARMS` and `arm_steps()` in `benchmark.py`.
_Avoid_: comparison group, strategy

**Gold**:
The answers a dataset labels for each sample: `positive_ids` are true issues and `negative_ids` are decoys. A calibration round scores against it: reporting a positive is a hit and reporting a decoy a false positive; an ID the gold does not label waits for blind review, and until then the record has no precision.
In the code: a sample's `gold`; what formal gold must meet is in `benchmarks/README.md`.
_Avoid_: ground truth, answer key

**Decoy**:
A location the gold labels negative: it looks like an issue but is not, and measures whether a model reports false positives.
In the code: `gold.negative_ids`.
_Avoid_: bare negative (only the field name), trap, false positive (that is the result of reporting a decoy, not the decoy itself)

## Releases

**Build provenance**:
The record that a release file was built by this repository's release workflow, from which commit and tag. GitHub Actions signs it through Sigstore and anyone can check it with `gh attestation verify`; it shows where a file was built, not that the code in it is safe.
In the code: the `actions/attest-build-provenance` step of `.github/workflows/release.yml`, whose subjects are the zip, the release SBOM, the tool image SBOMs for amd64 and arm64, and `SHA256SUMS`.
_Avoid_: bare provenance (an observation's `provenance` field, naming the harness collector that produced it such as `adapter.http`; only trusted ones count for an oracle), signature (what is signed is this record, not the file itself)
