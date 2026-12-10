# Design (draft)

## Users

| User | Needs | Where they see it |
| --- | --- | --- |
| Customer | A calm answer in their language, protection, honesty about next steps | Chat |
| Support agent (L1 or L2) | Clean summaries, quick approve or reject | Staff console (proposals, tickets) |
| Fraud analyst | Why the agent acted, suspicious chats, kill switch | Audit viewer, staff console |
| Compliance and audit | Every decision, policy version, privacy | Audit viewer, `verify_chain.py` |
| Operations manager | Volumes, response times, agreement, cost | Dashboard (`GET /stages`, usage) |

## Architecture: what is AI, what is code, where a person approves

```mermaid
flowchart LR
  C[Customer message<br/>POST /message] --> R[Redact personal data<br/>strip verification answers]
  R --> K[Code signals<br/>keywords EN/MS/Manglish, typo tolerant]
  R --> M[AI: model reads redacted text<br/>JSON: case type, confidence, signals]
  M --> V{Output valid?<br/>schema check, 1 retry}
  V -- no --> F[Fail-safe: no action, handover<br/>NFR-02 / H-09]
  K --> S[Safety screen<br/>A4 triggers, never / human-only]
  V -- yes --> S
  S -- attacker or human-only --> H[Handover P1-P3<br/>case summary]
  S --> VER[Step-up verification<br/>OTP + 2 answers, code only]
  VER --> I[Investigation tools<br/>parallel, validated]
  I --> RS[Risk score, band, tier<br/>A2 / A8 in code]
  RS --> PE[Policy engine<br/>catalogue, stage, limits,<br/>matrix, confidence]
  PE -- execute --> T[Tool call<br/>idempotent]
  PE -- propose --> P[propose_action]
  P --> HUM((Staff approve<br/>or reject))
  HUM --> ST[Stages: agreement,<br/>A6 promote / demote]
  PE -- handover --> H
  T & P & H & S & VER & I --> A[(Hash-chained audit log<br/>tokens, signed anchors)]
```

- **AI** (the model) only reads the customer's redacted text and returns a structured classification. It never sees
  verification answers, codes, emails or phone numbers, it never writes the replies, and it never calls tools.
- **Code** does verification, investigation, risk score, policy engine, stages, replies (from reviewed templates in
  three languages), handover and audit.
- **People** approve every proposal (Shadow and Approval stages), decide every Human-only action, answer handovers,
  and can override stages or use the kill switch (`POST /admin/stage` with an allowed role, `POST /kill_switch`).

## Flow of one chat

Turn 1:
- greet with AI disclosure and the offer of a human
- safety screen
- start verification and ask for the code plus two details in one message (FR-04: fewest questions)

Turn 2 and later:
- collect answers across turns, and check them only when the code and two answers are there (so we never waste an
  attempt)
- once verified: investigate in parallel
- confirm the payment with the customer if their message did not already say it was a scam
- decide each action through the policy engine
- hand over with a priority and a summary

When a hold proposal is waiting and the emergency hold could apply, the chat stays open and asks useful questions.
After 5 minutes without a human answer, the agent places the emergency hold if the policy allows it.

## Human approval

| Action | Agent |
| --- | --- |
| A-01 reply, A-02 own history | Alone |
| A-03 dispute | Stage-dependent (starts in Shadow, so proposed) |
| A-04 hold | Proposed until earned. Alone only in Autonomous within limits, or as an emergency hold in Approval or Autonomous |
| A-05 freeze, A-07 contact change | Proposed (A-07 handed to staff without a proposal from chat: O-decision for attacker safety) |
| A-06 recall, A-08 release | Human only (A-08 handed to staff without a proposal) |
| A-09, A-10, A-11 | Never |
