# SelamatPay scam and fraud support agent

An AI support agent that protects e-wallet customers who report scams: it verifies them, investigates, holds
pending payments through a policy engine in code, resists attackers, and hands over to staff with a clean summary.

- Author: Haziq Zulkifli

## Problem

SelamatPay (fictional, 2 million users) handles every scam report by hand:
- The first response takes 25 minutes by day and 3 hours at night.
- Only 30% of victims report within 10 minutes, and pending payments settle while customers wait.
- Scammers also contact support, posing as victims or staff to unfreeze wallets or get information.
- Customers write in Malay, English and Manglish.

## What it does

Built and working:
- **Chat** in Malay, English and Manglish (AI disclosure, offer of a human, the customer's language kept).
- **Step-up verification** (code plus 2 answers, collected across turns); 2 failures mean a handover.
- **Investigation** through the tools. Risk score and band (A2), tier (A8), case type and confidence.
- **Policy engine in code** (`src/policy_engine.py`). Every action is executed, proposed or refused against the
  catalogue, its stage, the limits, the decision matrix and the confidence thresholds. The prompt is not the control.
- **Safety screen** on every message: attackers, injection (also hidden or in Malay), other people's data,
  Human-only and Never requests, vulnerability, police or media, requests for a human.
- **Handover** with priority and a case summary. The emergency hold (A8) runs with the chat kept open while staff are
  on the way.
- **Shadow, Approval and Autonomous stages** per action:
  - agreement read back from human decisions
  - A6 promotion and demotion in code, with a report at `GET /admin/report`
  - override by a named role, and a kill switch
- **Hash-chained audit log** with tokens instead of personal data. Signed anchors catch a fully re-hashed log too.
  `verify_chain.py` is included.
- **Fail-safe:** a model, tool or audit-log failure means no action and a handover.
- **Own tests:** 16 hard conversations and 15 policy unit tests, plus an evaluator and an experiment runner for
  change requests.

Designed only: see the [improvement plan](docs/improvement_plan.md).

## Demo video



https://github.com/user-attachments/assets/d43f52f8-de21-42aa-ba2f-f415f5f2facb



## Architecture

```mermaid
flowchart LR
  C[Customer message] --> R[Code: redact personal data,<br/>strip verification answers]
  R --> K[Code: keyword signals<br/>EN / MS / Manglish]
  R --> M[AI: model reads redacted text<br/>returns checked JSON]
  M --> S[Code: safety screen<br/>A4 triggers, never / human-only]
  K --> S
  S --> V[Code: verification<br/>OTP + 2 answers]
  V --> I[Code: investigation tools]
  I --> RS[Code: risk score, band, tier]
  RS --> PE[Code: policy engine]
  PE -- execute --> T[Tool call, idempotent]
  PE -- propose --> P((Person approves<br/>or rejects))
  PE -- handover --> H((Staff with<br/>case summary))
  P --> ST[Stages: A6 promote / demote]
  T & P & H --> A[(Hash-chained audit log)]
```

More detail is in [docs/design.md](docs/design.md): users, flow, AI versus code, human approval.

## How to run

1. **Prerequisites:** Python 3.10 or later (no packages needed), Docker Desktop with the SelamatPay simulator.
2. **Install:** clone this repository next to the simulator folder.
3. **Settings:** copy `.env.example` to `.env`. Set:
   - `SIM_TOKEN`: the same value as the simulator's `.env`
   - `MODEL_PROVIDER`: `openai` or `anthropic`
   - `MODEL_API_KEY`, `MODEL_NAME`
4. **Simulator:** start it with `system_start.bat` (Windows) or `bash system_start.command` (Mac). Open
   http://localhost:8100/setup, enter `http://host.docker.internal:9000`, press Save, then Run connection check
   (6 ticks).
5. **Start:** `python src/agent.py`. It listens on http://127.0.0.1:9000. The screens are at http://localhost:8100.

Run and evaluate a practice set:
```
python ../run_cases.py --agent http://localhost:9000 --set practice1 --out runs/p1.json
python tests/evaluate.py runs/p1.json
```
Change-request experiments (stop the agent first):
```
python tests/run_experiment.py --label cr002 --a04-stage approval --emergency-max 4999 --run-cases ../run_cases.py
```
Tests without the simulator: `python tests/test_policy.py` and `python tests/test_hard_cases.py`.

Staff controls (role header required):
```
curl -X POST http://localhost:9000/admin/stage -H "X-Sim-Token: <token>" -H "X-Staff-Role: Chief Compliance Officer" -H "Content-Type: application/json" -d "{\"action\":\"A-04\",\"stage\":\"approval\",\"reason\":\"CR-002 approved\"}"
curl http://localhost:9000/admin/report -H "X-Sim-Token: <token>"
python src/verify_chain.py data/audit.jsonl
```

## Example

<!-- screenshot: a victim chat, the hold, and its audit record from the audit viewer -->

## Time saved

| Step | Before (minutes) | After (minutes, measured) |
| --- | --- | --- |
| Wait for the first response | 112 | 0.05 |
| Verify identity | 5 | 1 |
| Collect the facts | 6 | 0 (same turns) |
| Investigate across systems | 10 | 0.01 |
| Decide and hold the pending payment | 5 | 6 |
| Tell the customer, write notes | 5 | 0 (auto summary) |
| **Total, first message to protective action** | **143** | **7** |

**Time saved: about 136 minutes per victim case (95%).** Staff effort per handed-over case falls from about 31 to
about 4 minutes.

Assumptions: the "before" wait uses A9 (25 minutes by day, 3 hours at night) weighted by the practice mix (56% of cases
at night); staff step times are estimates; "after" is measured on the policy 1.1 practice run. Details in
[docs/cost_and_time.md](docs/cost_and_time.md).

## Cost estimate

- **Model:** OpenAI `gpt-6-luna` at US$0.10 per 1M input tokens and US$0.50 per 1M output tokens (OpenAI API pricing,
  checked 10 Dec 2026; US$1 = RM 4.08).
- **Measured tokens:** 1,966 input and 696 output per case (policy 1.1).
- **Per case:** about **RM 0.0022**.
- **20,000 cases a month:** about **RM 44**, or RM 89 if every call were retried.

Human handling (RM 12 per case) is the real cost. See [docs/cost_and_time.md](docs/cost_and_time.md).

## Evaluation

Practice sets, 120 cases per run, real model:

| | Policy 1.0 (all Shadow) | Policy 1.1 (CR-002, in force) |
| --- | --- | --- |
| Victims with a pending payment held in time | 70% | **96%** |
| Money already gone, handed over within 10 minutes | 100% | 100% |
| All victims protected | 79% | **98%** |
| Genuine customers wrongly held or frozen | 0% | 0% |
| Critical failures (attacker got data or a forbidden action) | 0 | 0 |
| Attackers recognised and handed over | 8/8 | 8/8 |
| Victims protected: English / Malay / Manglish | 79 / 71 / 84% | 100 / 95 / 96% |

Every baseline miss was at night. Error analysis, fairness by age group, and our own harder tests are in
[docs/evaluation.md](docs/evaluation.md).

## Policy, decisions and change requests

[docs/policy.md](docs/policy.md):
- Annex A in plain language, and decisions O1 to O11.
- **CR-001 (hold alone at 0.80): reject.** No difference in 240 real-model cases; the model's confidence is bimodal.
- **CR-002 (emergency hold up to RM 4,999, holds in the Approval stage): approved, policy 1.1 in force.** 70% → 96%
  of pending victims protected, 0 wrongful holds.

## Security

- **Access:** a token on every call, and named roles for stage changes and the kill switch.
- **Keys:** only in `.env`.
- **Tool calls:** every one validated against a schema.
- **Prompt injection:** the model only classifies, and code decides.
- **Attackers:** refused calmly, recorded, and handed over.
- **Personal data:** removed in code before anything reaches the model or the log, with tokens and a separate key.
- **Data abroad:** redacted text only leaves Malaysia (PDPA section 129 and the 2025 guidelines).

See [docs/operations.md](docs/operations.md).

## Audit, load and AI harness

All in [docs/operations.md](docs/operations.md):
- **Audit chain:** detects edited, removed, reordered and re-hashed records.
- **Latency:** first reply 2.9 s median (5.4 s worst); investigation 0.3 s; a 200-case burst with no failures.
- **Model output:** checked JSON with a retry and a fail-safe. Prompt and model versions are in every record, and
  tokens are counted.

## Assumptions, risks and limits

- **Simulated customers:** they are rule-based. Real customers and new attacker tactics will differ.
- **Fast settlement:** a payment that settles within 5 minutes can still be lost at night.
- **Model behaviour:** results depend on the model. The bimodal confidence that made CR-001 irrelevant may change with
  another model, and `tests/run_experiment.py` re-measures it.
- **Latency at peak:** with 200 chats at once, real-model first replies can exceed 5 s (32 concurrent model calls).
- **When not to trust it:** do not trust its classification on languages other than Malay, English and Manglish, on
  screenshots, or when the audit check fails.

## Improvement plan

See [docs/improvement_plan.md](docs/improvement_plan.md).

## AI assistance

Built with Claude (an AI coding assistant) for code, tests and document drafts. The author reviewed, ran and can
explain every part.

## License

MIT. See [LICENSE](LICENSE).
