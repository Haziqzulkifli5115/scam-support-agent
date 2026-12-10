# Cost estimate and time saved

## Cost per case and per month (NFR-06)

**Measured tokens.** From the audit log of the real-model runs. The `classify` records carry token counts, and
verification-only replies make no model call.

| Configuration | Model calls per case | Input tokens per case | Output tokens per case |
| --- | --- | --- | --- |
| Policy 1.0 (all Shadow) | 1.25 | 1,061 | 345 |
| Policy 1.1 (CR-002, recommended: longer chats while the emergency hold waits) | 2.31 | 1,966 | 696 |

**Price.** OpenAI `gpt-6-luna`, standard tier: **US$0.10 per 1M input tokens, US$0.50 per 1M output tokens**.
- Source: OpenAI API pricing page (developers.openai.com/api/docs/pricing), prices set at the GPT-6 launch on
  22 Sep 2026, confirmed by third-party price trackers in Oct–Nov 2026.
- Checked 10 Dec 2026.
- Exchange rate: US$1 = RM 4.08 (mid-market, Wise and Revolut, 10 Dec 2026).

| | Policy 1.0 | Policy 1.1 |
| --- | --- | --- |
| Model cost per case | US$0.00028 = **RM 0.0011** | US$0.00054 = **RM 0.0022** |
| 20,000 cases a month | US$5.57 = **RM 23** | US$10.89 = **RM 44** |
| Worst case (every call retried once) | RM 46 | RM 89 |

**The model is not the cost that matters.** Human handling is: RM 12 per human-handled case (A9).

| Per 20,000 cases a month | Today (all human) | With the agent (policy 1.1) |
| --- | --- | --- |
| Human-handled cases | 20,000 × RM 12 = RM 240,000 | 88% handed over (106/120) × RM 12 = RM 212,000 (shorter cases; see time saved) |
| Model | RM 0 | RM 44 |
| Victim losses avoided | baseline | In practice, 15 more pending victims per 120 cases were protected than under policy 1.0. Scaled at the practice mix that is about 2,500 a month, though the real mix of reports will differ, so treat this as an upper bound. |

Not included: hosting the agent (a small server; it ran 200 concurrent chats on a laptop) and staff time to review
the dashboard.

## Time saved per case

"Before" uses A9 (first human response 25 minutes by day, 3 hours at night) and the practice mix (67 of 120 cases at
night, 56%). "After" is **measured** on the policy 1.1 run (`runs/cr002_v2`, simulated minutes from the simulator's
event log).

| Step | Before (minutes) | After (minutes) |
| --- | --- | --- |
| Wait for the first response | 112 (0.44 × 25 + 0.56 × 180) | 0.05 (first reply 2.9 s median) |
| Verify identity | 5 | 1 (verified at +1 min median) |
| Collect the facts | 6 | 0 (asked in the same turns as verification) |
| Investigate across systems (transactions, devices, cases, alerts, payee) | 10 | 0.01 (0.3 s median, parallel tool calls) |
| Decide and act: hold a pending payment | 5 | 6 (protective hold at +7 min median, by the agent's emergency hold or a staff approval) |
| Tell the customer and write case notes | 5 | 0 (summary written by the agent) |
| **Elapsed, first message to protective action or closure** | **143** | **7** for victims (2 min median chat for all cases) |
| Staff effort per handed-over case (reading, deciding) | 31 (all steps above except waiting) | about 4: read the summary and approve (assumption: 3 min to read, 1 to decide; customers are not asked again) |

**Time saved: about 136 minutes elapsed per victim case (95%)**, and about 27 minutes of staff effort per
handed-over case (87%).

Assumptions:
- Staff "before" step times are estimates for a trained agent working one case.
- Simulated customers answer in 1–3 minutes, so real customers may be slower.
- "After" includes staff review, but not the queue wait for P3 cases, which do not affect protection.
