# 程式碼審查規範 — 0.2.1

審查（review）一份 diff 時讀這份規範，實作時不必讀。這裡只收工具抓不到的判斷題；lint、型別、測試、manifest、雙語文件結構與模組對照表，已經由 `ruff`、`mypy`、pytest 與 CI 檢查，不在這裡重複。每一條都要對照 diff 檢查過；回報時寫明理由，並引用 diff 裡的那一段，沒有問題的條目不用回報。

## 文件與程式一致

- 改變模組的職責、介面或續跑規則時，對照三份文件的描述，確認仍然正確：`IMPLEMENTATION.md` 的模組契約、`docs/ARCHITECTURE.md` 的模組對照表、`GLOSSARY.md` 的用語。測試只檢查模組有列進對照表，不檢查描述對不對。
- 描述過時（stale description）：diff 讓哪一段描述不再正確，那段就跟著改，包括說明、註解、docstring、README 目錄樹，以及 README「系統架構與流程」的各階段模組表。常見的情況有：刪掉一條路（參數、函式、快取）、階段改用另一個模組、元件改在別處執行或改對別的對象生效。

## 行為變化

- 重構宣稱行為不變時，既有測試的斷言不改。只換假造的層次不算改斷言，例如把 monkeypatch 改成注入 `FakePort`。斷言改了，PR 內文就要寫明是哪一項刻意的行為變化。
- 新增的測試如果在舊程式上本來就會通過，PR 內文要標成特性測試（characterization test），不寫成紅燈轉綠。

## 續跑與保留

- 階段的輸出欄位（例如 `commander_plan`、`report_order`）跟保留的答案一起失效：重問之前先清掉舊的輸出，失敗時不留下讓下次續跑誤判的狀態。
- `StageAnswers.answer` 的區塊裡，只放依賴這份答案的檢查：例外離開區塊時，這個角色保留的答案會被丟掉，所以無關的檢查一失敗，好的答案在下次續跑時也得重問模型。

## 測試

- 測試透過公開介面驗證行為。預期值來自獨立的來源，例如字面值、規格或算好的例子，不照著程式的算法重算一次。

## 證據

- PR 內文、`docs/VALIDATION.md` 與 `docs/image-validation.json` 裡每一句「跑了什麼、結果如何」，都對得上一份產物：收據、指令輸出、`docker image inspect`、CI log。從結束碼、流程或前提推出的結論，寫明是推論與它的依據。例如 `verify-linux.sh` 結束碼 0 不代表前端檢查有跑，要看它最後一行列出的略過階段；映像 ID 變了不代表重建過，要看 `created`。
- 數字（測試數、案例數、先紅時失敗的組成）照產物上的值寫，不憑記憶或推算。後來的 commit 改變了數字（例如多了測試），就重新量過再改。

---

# Code review standards — 0.2.1

Read these when reviewing a diff; implementation does not need them. They hold only the judgement calls no tool catches; lint, types, tests, the manifest, the bilingual document structure and the module map are checked by `ruff`, `mypy`, pytest and CI and are not repeated here. Check the diff against every item; report each finding with the reason and quote the hunk, and leave out items with nothing to report.

## Docs match the code

- When a change alters a module's responsibility, interface or resume rules, check that three descriptions still hold: the module contract in `IMPLEMENTATION.md`, the module map in `docs/ARCHITECTURE.md`, and the terms in `GLOSSARY.md`. The tests only check that a module is listed in the module map, not that its description is right.
- Stale descriptions: when the diff makes a description untrue, that description changes with it, whether it is an explanation, a comment, a docstring, the README tree or the per-stage module table in the README's "Architecture Overview". Typical cases: a path goes (a parameter, a function, a cache), a stage moves onto another module, or a component runs somewhere else or applies to someone else.

## Behaviour changes

- A refactor that claims unchanged behaviour leaves existing test assertions as they are. Changing only the layer that is faked, such as a monkeypatch replaced by an injected `FakePort`, is not changing an assertion. When an assertion does change, the PR body names the deliberate behaviour change it belongs to.
- A new test that already passes on the old code is labelled a characterization test in the PR body, not written up as going from red to green.

## Resume and kept answers

- A stage's output fields (such as `commander_plan` and `report_order`) are invalidated together with the answer kept for them: clear the old output before asking again, so a failure leaves no state a later resume would misread.
- The block of `StageAnswers.answer` holds only the checks that depend on that answer: an exception leaving the block discards the role's kept answer, so an unrelated check that fails makes a later resume ask the model again for an answer that was fine.

## Tests

- Tests verify behaviour through the public interface. Expected values come from an independent source, such as a literal, the spec or a worked example, not from recomputing them the way the code does.

## Evidence

- Every statement of what ran and how it came out, in a PR body, `docs/VALIDATION.md` or `docs/image-validation.json`, matches an artefact: a receipt, command output, `docker image inspect`, a CI log. A conclusion drawn from an exit status, a workflow or a precondition says it is an inference and what it rests on. `verify-linux.sh` exiting 0, for one, does not mean the frontend checks ran: its last line names the skipped stages. A changed image ID does not mean a rebuild: `created` says.
- Numbers (test counts, case counts, what failed while a test was red) are the artefact's values, not remembered or worked out. When a later commit changes one (a test is added, say), measure it again before changing it.
