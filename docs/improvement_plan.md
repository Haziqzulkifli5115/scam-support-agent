# Improvement plan

This is a starting draft. Rewrite it in your own words, because the plan should be your view.

## 1. Where the agent still fails, and what I would do next

| Weakness | Evidence | Next step |
| --- | --- | --- |
| Payments that settle within 5 minutes are lost if staff have not answered | 1 of 57 pending victims in the CR-002 run | Start the emergency-hold clock when the scam is reported, not when the proposal is made. This needs a change request: A8 says "no human has responded within the P1 target". |
| The model is close to the 5-second first-reply target (5.4 s worst) | Real-model runs | Send the fixed greeting and verification request without waiting for the model; classify in parallel. |
| Most cases still go to a person (106/120) | Mostly required by A4 or the matrix | Morning batch for completed night P3 notifications (19–20 per run); see section 2. |
| Keyword signals are hand-written and can miss new slang | Typos handled, but new tactics are untested | Add every miss from staff review to a test set; let reviewers' decisions suggest new signals (a possible bonus item). |
| Customer groups beyond age and language are not tested | Practice data | Add region and new-account groups to the fairness report once there is more data. |
| Mandarin is not supported | Out of scope | Add Mandarin templates and test cases (a possible bonus item). |

## 2. What SelamatPay could change in how it works

- **Product.**
  - A cooling-off delay of 10–30 minutes on first transfers to a new payee above RM 500, with an in-app "Is someone
    telling you to do this?" check.
  - A "report scam" button that starts verification before the chat begins.
  - These stop scams before the chat, which the A9 figure supports: only 30% of victims report within 10 minutes.
- **Staffing.** Move 2 of the 20 day staff to the night shift. At night P1 decisions took a median 10 minutes and
  handovers 31.5 minutes median, 5.5 hours at the 90th percentile.
- **Policy.**
  - Approve CR-002 now.
  - Promote A-03 (dispute tickets) once it has 200 agreed cases.
  - Add a morning batch for night P3 notifications where the agent's action is already complete.
  - Review the RM 4,999 emergency limit after 3 months of real data.

## 3. Plan

| Order | What | Why first | Effort | Cost | Who must change | Risk |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Approve CR-002 (policy 1.1) | Largest protection gain: 70% → 96% of pending victims, at RM 0 | Days | RM 0 | Chief Compliance Officer; Head of Fraud Risk to review | Wrongful holds rise if the model misclassifies. Monitored by A6 demotion and the dashboard. |
| 2 | Greeting before the model, plus an earlier emergency clock | Latency target and the fast-settle misses | 1–2 weeks | Developer time | Developer; CR for the clock | Low |
| 3 | Night P3 morning batch | Cuts the night queue by 19–20 cases per 120 | 2 weeks | Small | Operations manager | A missed notification. Mitigated because the action is already done and logged. |
| 4 | Cooling-off on new payees | Prevents losses before contact | 1–2 months | Product team | Product and Compliance | Customer friction. Pilot on large first transfers only. |
| 5 | Night staffing change | Faster human decisions | Next roster | Shift allowances | Head of Customer Operations | Fewer staff by day. Check day P1 waits after the change. |
