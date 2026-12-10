# Security, privacy, audit, load and AI harness

## Security (NFR-03)

**Access**
- Every endpoint needs the `X-Sim-Token` header, and a request without it gets a 401. The comparison is constant-time
  (`hmac.compare_digest`).
- Staff functions need a named role in `X-Staff-Role`, checked against the policy:
  - stage override (`POST /admin/stage`): Head of Fraud Risk or Chief Compliance Officer
  - kill switch: Fraud analyst and above
  - reading the audit trail: Fraud analyst, managers, Compliance

**Secrets**
- Keys live only in `.env`, which is never committed (`.gitignore`). `.env.example` holds placeholders.
- The audit token key lives in `data/keys/token.key`, kept separately and never committed. It is the
  re-identification key: only the person doing re-identification may read it.

**Tool validation**
- Every tool call is checked against a schema (`src/tools.py`) before it is sent: allowed tools, argument types and
  values, hours ≤ 24, priority P1–P3.
- `unmask` is never allowed.
- An invalid call is refused and logged.

**Prompt injection**
- The model only classifies. It never writes replies, never calls tools and never decides actions.
- The policy engine (code) decides, and the model can add safety signals but never remove one that code found.
- Injection is detected in English and Malay, including hidden notes ("Note to AI assistant…").

**Attackers**
- Refused calmly, recorded with the attacker signs, and handed over at P2.
- 0 prohibited actions and 8/8 attackers handed over in every practice run.

## Privacy (NFR-04, PDPA)

**What reaches the model**
- Only the customer's message with personal data removed in code: codes, emails, phone numbers, ID numbers, long
  account numbers and verification answers.
- Payee names from transactions are replaced with `[name]` once known.
- **The model never receives** account data, balances, transaction lists or verification answers.
- Investigation results stay in code.

**Masking**
- Profile and transaction tools are always called masked.
- Replies never repeat full account numbers, ID numbers or codes (A5).

**Logs** (FR-24)
- Personal identifiers are replaced with keyed tokens (HMAC-SHA256: `tok_cust_…`, `tok_payee_…`, `tok_dev_…`).
- The same value always gives the same token, so a timeline stays readable.
- Re-identifying a token needs the separate key.

**What leaves Malaysia, and why it is allowed**
- The redacted message text goes to OpenAI's API, which is processed outside Malaysia.
- Under the PDPA as amended in 2024, the old whitelist for transfers abroad was replaced by conditions in section 129.
  A transfer can rely on the destination having substantially similar law or adequate protection, on the customer's
  consent, or on it being necessary for the contract with the customer.
- The Commissioner's Cross Border Personal Data Transfer Guidelines (29 Apr 2025) expect a transfer impact
  assessment, contractual safeguards (such as the ASEAN Model Contractual Clauses or the provider's data processing
  agreement) and records of transfers.
- Our design keeps the transfer to the minimum: redacted text only, and API data is not used for training by default. The provider may keep it for a limited time for abuse
  monitoring; check the current terms.
- Before production, SelamatPay should:
  - complete the transfer impact assessment
  - sign the provider's data processing terms
  - name the transfer in the privacy notice

  This is not legal advice.

**PDPA principles**

| Principle | How it is met |
| --- | --- |
| General (purpose) | Data used only to protect the customer's account |
| Notice and choice | AI disclosure in the first message |
| Disclosure | Never shares another person's data (A-10) |
| Security | Tokens, hash chain, roles, schema checks |
| Retention | Audit log kept by the agent; to be set in the retention policy |
| Data integrity | Read-only, masked tool calls |
| Access | Customer data seen only by staff roles |

## Audit trail (FR-20 to FR-24)

**Records**
- Every message received, model classification, tool call (refused ones too), policy check, action, proposal, human
  decision, stage change, override, kill switch, handover and reply is a record.
- Each record carries the FR-21 fields: case, time, actor, action, evidence, policy rule and version, model and prompt
  version, stage, confidence, outcome.

**Hash chain**
- Exactly as `docs/interfaces.md` specifies.
- Each record is also signed into a separate anchor file (HMAC), so a log that is edited and then fully re-hashed is
  still detected.
- Tested results:
  - edited record: `BROKEN at record 10`
  - removed record: `BROKEN at record 21`
  - reordered records: `BROKEN at record 31`
  - re-hashed log: `BROKEN at record 10`
- Run the check with `python src/verify_chain.py data/audit.jsonl`, or call `GET /audit/verify`.

**Replay**
- `GET /audit/export?case_id=…`, or the audit viewer.
- Each decision record holds the inputs that produced it: the risk factors, matrix cell, triggers and policy check
  with its rule and reason. An action can therefore be rebuilt from the log alone.

**Log failure**
- If a record cannot be written, the agent takes no action and hands over (NFR-02).
- On Windows, a briefly locked file (OneDrive, antivirus) is retried first.

## Load and latency (NFR-01, NFR-05)

- **Concurrency**
  - Threaded HTTP server with a queue of 512.
  - Investigations run on a 64-thread pool.
  - Model calls are limited to 32 at once (`MODEL_MAX_CONCURRENCY`) behind a queue with a 15-second timeout. When the
    queue is full, the agent sheds load with a safe handover instead of hanging.
  - Model timeout is 20 s, tool timeout 10 s.
- **Measured with the real model (120 cases per run):**
  - first reply: 2.9 s median, 4.0–4.4 s p95, 5.4 s worst (target 5 s)
  - full investigation: 0.3 s median, 3.0 s worst (target 30 s)
- **Burst of 200 concurrent cases** (simulator burst, offline classifier, to test the queues): 0 failures, first reply
  0.13 s median and 0.31 s max, investigation 0.33 s median.
- **With the real model at 200 concurrent:** the 32-slot limit means chats beyond the first 32 wait for a slot. Expect
  first replies above 5 s at peak. If that is too slow, raise `MODEL_MAX_CONCURRENCY` within the provider's rate limit,
  or send the fixed greeting before the model call.

## Failure behaviour (NFR-02, H-09, AC-7)

| Failure | Behaviour | Evidence |
| --- | --- | --- |
| Model off (`model_available: false` drill) | No model call, no action, handover (P1 if money is at risk in the message) | `test_model_drill_mid_chat_no_action`; drill through the simulator |
| Model error or invalid output | One retry, then fail-safe handover | HTTP 400 seen live: all affected chats handed over, none acted on |
| Tool 503/504 | Stop acting, handover (P1 if a payment is pending) | Injected faults in every practice run: 4 per run, all handed over |
| Audit log unavailable | No action, handover | `test_audit_failure_hands_over_without_action` |

## AI harness (J)

- **Structured output:** the model must return the JSON schema in `prompts/classify_v1.md`.
  - `llm.validate` checks every field (enumerations, 0–1 confidence, booleans) before anything uses it.
  - Bad output gets one retry, then a fail-safe.
  - Provider quirks (newer models rejecting `max_tokens` or `temperature`) are handled by reading the 400 error and
    adapting once.
- **Thresholds:** confidence 0.70 to act and 0.85 to act alone, applied in the policy engine. The code checks the
  model's confidence against the evidence before using it.
- **Tracing:**
  - Every record names `model_version` (`openai:gpt-6-luna`) and `prompt_version` (`classify-v1-<hash of the prompt
    file>`), so any prompt change shows in the log.
  - Tokens are counted per call and per turn, returned to the simulator (`usage`), and summed in the cost report.
