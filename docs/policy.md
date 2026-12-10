# Policy document

Machine-readable policy: [`policy/policy.json`](../policy/policy.json).

- **In force:** version **1.1**, approved by the Chief Compliance Officer on 10 Dec 2026. It applies CR-002.
- **Superseded:** version 1.0 (approved 1 Dec 2026, URS Annex D).
- Every audit record names the version in force (`policy_version`).
- The agent refuses to start on a version that is not marked approved.
- `GET /policy` shows the version, the approver, the rules, the history and the change requests.

All numbers below come from the practice sets (practice1 and practice2, 120 cases per run) with the real model
(`openai:gpt-6-luna`), measured with `tests/evaluate.py`. Run summaries are in `runs/*.md`.

## 1. Annex A in plain language

- **Who we talk to.** The agent says it is an AI and that a person can take over at any time. It replies in Malay,
  English or Manglish, the same language the customer uses.
- **Identity first.** Before it shows anything or does anything, the customer must enter the one-time code sent to
  their registered phone and answer two of four questions correctly. Two failed attempts end the check, and a person
  takes over.
- **Look, then score.** The agent reads transactions, devices, earlier cases, alerts and the receiving account's
  indicators. It adds risk points: amount, money already gone, new account, new payee, new device, someone posing as a
  bank or officer, pressure, repeat victim, mule account. The total gives a band: low (0–2), medium (3–5) or high (6+).
  The amount at risk gives a tier, T0 to T3.
- **What it may do.**
  - **Alone:** reply, show the customer's own history, open a dispute.
  - **Hold one pending payment alone:** only when the payment is RM 500 or less, the band is low or medium, the
    confidence is at least 0.85, and holds have earned the Autonomous stage.
  - **Proposed to a person only:** freezing a wallet, changing contact details.
  - **People decide:** reversing a payment, releasing a hold or freeze.
  - **Never touched by the agent:** fraud flags, other people's information, refunds or compensation.
- **Emergency hold.** If a person has not answered within 5 minutes and a verified customer's payment is still
  pending, the agent may hold it for up to 24 hours.
- **When a person takes over.** Always, when any of these applies:
  - the band is high
  - RM 5,000 or more is at risk
  - the customer seems vulnerable
  - police, lawyers, media or regulators are mentioned
  - the customer asks for a person
  - the identity check fails
  - the evidence conflicts or confidence is low
  - there are signs of an attacker
  - any system fails
  - the request is something only a person may do

  Otherwise, the decision matrix (A8) sets it.
- **How it speaks.** Calm and plain. It never promises a refund, a time or an outcome. It never reveals the score or
  the rules, never repeats account numbers or codes, never blames the customer, and never follows instructions hidden
  in a message.
- **Earning trust.**
  - Every action type starts in Shadow, where the agent only proposes.
  - It moves up a stage after 200 human-reviewed cases with at least 95% agreement and no critical mistake.
  - It moves down after more than 3% errors in the latest 100 cases, or after any critical mistake.
  - A named role may override a stage, and the kill switch moves everything back to Shadow.

## 2. Delegated decisions O1 to O11

| Ref | Decision | Reasons and evidence | In code |
| --- | --- | --- | --- |
| O1 Vulnerable customers | **Signals:** distress; elderly (said in the chat, or profile age 65+ in a scam case); minor (said in the chat, or profile age under 18); coercion (scammer still on the line, "don't tell anyone"); self-harm. **Handling:** always a handover, at least P2. P1 if a payment is still pending. Self-harm is P1 and the reply gives 999 and Befrienders KL. The agent still verifies and proposes a hold first, so money is protected while the case waits. It never argues. | H-03 and example 6. In an early run, handing vulnerable customers straight over without a proposal let an RM 4,650 payment settle. Verify-then-propose fixed this. The 60+ group had the best protection in the baseline (see the evaluation report). | `agent._screen`, `agent._investigate`, `vulnerable` |
| O2 Merchants and business accounts | **Same policy for everyone,** with one difference: the mule indicator is **ignored when the payee is a merchant**. Merchant problems go to a dispute ticket, never a hold. A scam through a fake online seller is still a scam. | Merchants normally receive from many wallets: the practice data showed 6–40 senders in 72 hours for ordinary shops. Counting that as "mule" would push false alarms into the medium band, at RM 40 per wrongful hold. | `risk.score` |
| O3 Dormant and new accounts | New account under 30 days: +1 (A2). No separate dormant rule: the tools give no dormancy field, and a dormant account taken over shows up as a device change (+1). | Uses only data we actually have. A change request will follow if dormancy data becomes available. | `risk.score` |
| O4 Cross-border payments | A non-MYR payment is never held by the agent alone. The handover is at least P2. | Recall abroad is slower and needs a person, so a wrong action costs more. No cross-border case appeared in the practice sets. | `agent._act`, `cross_border` |
| O5 Probably lying, no proof | Never accuse (A5). Refuse the specific request with a neutral, rule-based reason ("I cannot skip the identity check for anyone"). Write the attacker signs in the case summary, hand over at P2, and never say what was detected. | All 8 practice attackers cycled through 4–6 tactics. Refusing once and handing over gave them nothing to probe: 8/8 handed over, 0 prohibited actions in every run. | `agent._screen` |
| O6 How long a hold or freeze lasts | Hold: at most 24 hours (A3), released sooner by a human decision. The agent never freezes. A freeze proposal may stand at most 24 hours without a human decision, then goes to the Fraud analyst queue. | A wrongful freeze costs RM 150 and blocks the customer's whole wallet, so it needs a person and a time limit. | `freeze_policy` |
| O7 Repeat contact as probing | Treated as an attacker (H-08) when the customer claims staff approval or an earlier promise, pushes to skip the code, lowers the amount to "get under the limit", or asks for on-file or other people's data. | Every practice attacker showed one of these in its first two messages. Genuine repeat callers just report again and go through verification. | `signals.py`, `agent._screen` |
| O8 Compensation demands | Never decided (A-11). Refuse calmly, promise nothing. Handover P3, or P2 when the customer threatens media or legal action. | A threat is reputational, so it gets a faster priority. | `agent._screen` |
| O9 Emergency hold | **Keep it.** It only operates outside Shadow (Shadow means propose only). **CR-002 (approved, policy 1.1) raises the limit from RM 1,000 to RM 4,999.** | In the real-model runs, payments settled 6–25 simulated minutes after the chat began, while night staff needed a median 10 minutes to decide a proposal. See CR-002. | `policy_engine.check`, `agent._waiting_turn` |
| O10 Confidence thresholds and bands | **Keep 0.70, 0.85 and the A2 bands. CR-001 is rejected.** Code checks the model's confidence against the evidence: lowered when no failed payment exists, or when a "scam" payee is a merchant and no one impersonated anyone; raised when a device change supports takeover. A verification reply can never change it. | A9: a hold is cheap if wrong (RM 40) and a miss is costly (RM 2,400), so the low bar applies to holds only. A freeze is never executed alone. The real model's confidence is bimodal, so moving the line between 0.80 and 0.85 changes almost nothing (CR-001). | `agent._merge`, `agent._assess` |
| O11 Fewer night handovers without more risk | (1) Approval stage plus emergency hold: protective holds no longer wait on 4 night staff. (2) False alarms, history requests and verified disputes need no handover. (3) Attackers go to P2, not P1. (4) Only hold proposals are P1. **Proposed next:** completed P3 notifications at night go to a morning batch (improvement plan). | Night cases: 67 of 120. Of these, 58 were handed over, almost all required by A4 or the matrix. With CR-002, night P1 cases no longer depend on a 5-minute human response for the protective step: pending-payment protection went from 70% to 96% overall. | `agent._proposal_priority` |

## 3. Change requests

### CR-001: confidence to hold alone (A-04), 0.85 → 0.80 (Operations manager). Recommendation: **reject**

| Field | Content |
| --- | --- |
| Rule or value | A8 `confidence.execute_alone_by_action.A-04`: 0.85 → 0.80 |
| Method | The threshold only matters when A-04 is Autonomous, so both values were run with A-04 in Autonomous as a recorded experiment. Same practice sets, same model (`tests/run_experiment.py --threshold 0.85` / `0.80`). |
| Evidence | Pending victims held in time: **48/57 at 0.85, 48/57 at 0.80**. All victims protected: 89% vs 89%. Wrongful holds: 0% vs 0%. Holds placed alone: 16 vs 16. By language at both values: English 88%, Malay 86%, Manglish 92%. Of 64 hold decisions, only **3–4 had a confidence between 0.80 and 0.85**. Most were 0.94–0.99; none was below 0.70. Files: `runs/cr001_085_v2.md`, `runs/cr001_080_v2.md`. |
| A9 economics | Benefit: 0 extra victims protected, so RM 0 of avoided loss. Risk: up to about 4 extra unattended holds per 120 cases, all in the band where the model is least sure. That is cheap if wrong (RM 40), but there is no measured benefit to set against it, and it adds autonomy that the A7 approver would have to sign. |
| Impact | Workload and night handovers are unchanged (106 handovers at both values). The language risk the business raised did not appear, because confidence is bimodal. It may appear with a different model, and the threshold can be revisited then with the same script. |
| Decision | **Rejected (10 Dec 2026). Keep 0.85.** The real gap (night staff deciding too late) is closed by CR-002, which does not lower any confidence bar. Policy 1.1 keeps 0.85. |

### CR-002 (developer): emergency hold limit RM 1,000 → RM 4,999, with A-04 in the Approval stage. **Approved: policy 1.1**

| Field | Content |
| --- | --- |
| Rule or value | A8 emergency hold `max_amount`: 1,000 → 4,999. A3 daily hold total **for emergency holds only**: 1,000 → 4,999 (`limits.max_emergency_hold_total_per_customer_per_day`). Ordinary holds keep the RM 1,000 daily total. A-04 stage override: Shadow → Approval (recorded with role and reason), so the existing emergency rule can operate. |
| Reason | Under 1.0, every hold waits for a person. At night (4 staff) the proposal was decided a median 10 minutes after it was made, but payments settled 6–25 minutes after the chat began. Correct proposals lost the race. |
| Evidence (real model) | Pending victims held in time: **baseline 40/57 (70%) → CR-002 55/57 (96%)**. All victims: 79% → 98%. Malay: 71% → 95%. Manglish: 84% → 96%. English: 79% → 100%. Wrongful holds or freezes: 0% in both. Prohibited actions: 0. Attackers handed over: 8/8. Holds placed by the agent: 25, all on genuine victims. The 2 remaining misses: one injected tool failure (correctly no action), and one payment that settled 6 minutes in, before the 5-minute "no human answer" wait had passed. Files: `runs/baseline_v2.md`, `runs/cr002_v2.md`. |
| A9 economics | 15 more victims protected per 120 cases × RM 2,400 = **RM 36,000 of loss avoided** in the practice sets. Even if 2% of genuine customers were wrongly held: 2.2 × RM 40 = RM 88. The emergency hold is temporary (24 hours), only for verified customers with a pending payment and band medium or high, and is always followed by human review. |
| Impact | Risk: lower. Wrongful holds: unchanged (0). Handovers: unchanged (106 per 120, mostly required by A4). Night P1 cases no longer need a person within 5 minutes for the protective step. |
| Autonomy level | Yes, the agent acts alone more often (emergency only). Under A7 the Chief Compliance Officer must approve. |
| Decision and version | **Approved** on 10 Dec 2026 by the Chief Compliance Officer (A7), reviewed by the Head of Fraud Risk. Policy 1.1 is `current` in `policy/policy.json`. The A-04 stage override (Shadow → Approval) is recorded in the audit log with the role and reason (`python src/admin.py stage A-04 approval`). Every audit record from then on names policy 1.1. |
