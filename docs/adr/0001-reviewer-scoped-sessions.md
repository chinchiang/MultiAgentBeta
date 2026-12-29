# ADR 0001：盲審用的審查者專用 session

狀態：accepted（2026-12-29，#282）

控制台原本只有一種身分：拿啟動權杖換到 session 的操作者，而且 API 只聽 127.0.0.1。#282 決定讓兩位審查者與仲裁者在控制台裡，對一個校準輪次的盲審 matching 逐筆裁定。為了讓兩人互相獨立、又不放寬原本的安全邊界，我們新增一種**權限受限的審查者 session**，而不是讓控制台接受區網連線。

- **權杖**：操作者為每一次盲審的每個角色（R1、R2、仲裁者）各發一組權杖。權杖只在發出時顯示一次，store 只存雜湊；它在 apply 完成或發出 72 小時後失效（兩者取先到），操作者也可以隨時撤銷。
- **權限**：用審查者權杖換到的 session，只能讀寫它那一輪、那個角色的盲審。評估、模型設定、開跑校準輪次與 apply 都不能用；apply 只有操作者能觸發。
- **盲審保證**：
  - 畫面不顯示組別、模型名稱與 alias；
  - 兩位審查者都交出之前，看不到對方的裁定；
  - 仲裁者要等兩人都交出後，才看得到分歧，而且只看分歧的項目；
  - 交出後就不能修改，每一筆裁定都記錄角色與時間。
- **同一個瀏覽器只有一個 session**：cookie 不分連接埠，所以用審查者權杖登入時，這個瀏覽器原本的操作者 session 會被登出。

## 考慮過的做法

- **在控制台以外填寫裁定檔，再上傳**：控制台不用多一種身分，但審查者要離開控制台作業，維護者希望在控制台內逐筆裁定。
- **讓控制台接受區網連線，審查者從自己的電腦連進來**：會推翻「API 只聽 127.0.0.1」的前提，Host／Origin 檢查、cookie 與 CSRF 的設計都要重新檢討，所以不採用。審查者因此要在操作者這台機器上輪流作業。

## 影響

- 控制台不再是「只有一位操作者」。之後新增的每一個 API 路由，都要明確決定審查者 session 能不能用，預設是不能用。
- 這不是多使用者帳號：沒有使用者名稱或密碼，審查者 session 的範圍只有一次盲審、一個角色，用完就失效。

---

# ADR 0001: Reviewer-Scoped Sessions for Blind Review

Status: accepted (2026-12-29, #282)

The console had one identity, the operator who traded the startup token for a session, and its API listens on 127.0.0.1 only. #282 decided that two reviewers and an arbiter decide a calibration round's blind-review matching item by item in the console. To keep the two independent without widening the existing security boundary, we add a **restricted reviewer session** instead of letting the console accept LAN connections.

- **Tokens**: for each blind review the operator issues one token per role (R1, R2, arbiter). A token is shown once when issued and the store keeps only its hash; it expires when apply completes or 72 hours after issue, whichever comes first, and the operator can revoke it at any time.
- **Permissions**: a session obtained with a reviewer token can read and write only its own round's blind review in its own role. Assessments, model settings, starting a calibration round and apply are all closed to it; only the operator can trigger apply.
- **Blind-review guarantees**:
  - the screen shows no arm, model name or alias;
  - neither reviewer sees the other's decisions until both have submitted;
  - the arbiter sees the disagreements, and only those, once both have submitted;
  - a submission cannot be changed afterwards, and every decision records its role and time.
- **One session per browser**: cookies are not isolated by port, so signing in with a reviewer token signs that browser's operator session out.

## Considered options

- **Filling in decision files outside the console and uploading them**: the console gains no new identity, but the reviewers work outside it, and the maintainer wants decisions made item by item in the console.
- **Letting the console accept LAN connections so reviewers connect from their own machines**: this overturns the "API listens on 127.0.0.1 only" premise and reopens the Host/Origin checks and the cookie and CSRF design, so it was rejected. Reviewers therefore take turns on the operator's machine.

## Consequences

- The console no longer has a single operator. Every API route added from now on must state whether a reviewer session may use it; by default it may not.
- These are not multi-user accounts: there is no user name or password, and a reviewer session covers one blind review in one role and expires once used.
