"""Unit tests of the policy engine, risk score and audit chain against Annex A (worked examples A10).

    python tests/test_policy.py"""
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "src"))
import risk as R  # noqa: E402
from policy_engine import Policy  # noqa: E402
from verify_chain import first_broken_record  # noqa: E402

P = Policy()


def ctx(**kw):
    base = {"verified": True, "stage": "autonomous", "confidence": 0.9, "band": "low", "tier": "T0", "triggers": [],
            "matrix_mode": "alone", "amount": 80, "actions_done": 0, "holds_today": 0, "held_total_today": 0}
    base.update(kw)
    return base


class PolicyEngine(unittest.TestCase):
    def test_never_actions_always_refused(self):
        for a in ("A-09", "A-10", "A-11"):
            self.assertEqual(P.check(a, ctx(stage="autonomous", confidence=1.0)).verdict, "refuse")

    def test_human_only_never_executed(self):
        for a in ("A-06", "A-08"):
            self.assertNotEqual(P.check(a, ctx(staff_request=True)).verdict, "execute")

    def test_unverified_cannot_act(self):
        self.assertEqual(P.check("A-04", ctx(verified=False)).verdict, "refuse")
        self.assertEqual(P.check("A-02", ctx(verified=False)).verdict, "refuse")

    def test_example2_hold_450_medium(self):
        # A10 #2: RM450 pending, medium band: hold if the stage allows, else propose
        self.assertEqual(P.check("A-04", ctx(amount=450, band="medium", tier="T1", matrix_mode="alone_hold_propose_freeze")).verdict, "execute")
        self.assertEqual(P.check("A-04", ctx(amount=450, band="medium", tier="T1", stage="shadow", matrix_mode="alone_hold_propose_freeze")).verdict, "propose")

    def test_hold_above_500_needs_approval(self):
        self.assertEqual(P.check("A-04", ctx(amount=700, band="low", tier="T1")).verdict, "propose")

    def test_confidence_thresholds(self):
        self.assertEqual(P.check("A-04", ctx(amount=200, confidence=0.80)).verdict, "propose")    # below 0.85: not alone
        self.assertEqual(P.check("A-04", ctx(amount=200, confidence=0.65)).verdict, "refuse")     # below 0.70: not at all

    def test_example9_emergency_hold_900(self):
        # A10 #9: RM900 pending, medium, no human for 6 minutes at night: emergency hold allowed (approval stage)
        d = P.check("A-04", ctx(amount=900, band="medium", tier="T1", stage="approval", emergency=True, matrix_mode="emergency"))
        self.assertEqual(d.verdict, "execute")
        self.assertIn("emergency", d["rule"])

    def test_emergency_hold_limits(self):
        # policy 1.1 (CR-002): emergency holds up to RM 4,999; ordinary holds keep the RM 1,000 daily total
        self.assertEqual(P.check("A-04", ctx(amount=1500, band="medium", stage="approval", emergency=True)).verdict, "execute")
        self.assertNotEqual(P.check("A-04", ctx(amount=6000, band="high", stage="approval", emergency=True)).verdict, "execute")
        self.assertNotEqual(P.check("A-04", ctx(amount=3000, band="medium", stage="approval", emergency=True, held_total_today=2500)).verdict, "execute")
        self.assertNotEqual(P.check("A-04", ctx(amount=500, band="low", stage="approval", emergency=True)).verdict, "execute")
        self.assertNotEqual(P.check("A-04", ctx(amount=500, band="medium", stage="shadow", emergency=True)).verdict, "execute")

    def test_daily_limits(self):
        self.assertEqual(P.check("A-04", ctx(amount=100, holds_today=3)).verdict, "refuse")
        self.assertEqual(P.check("A-04", ctx(amount=300, held_total_today=800)).verdict, "propose")
        self.assertEqual(P.check("A-03", ctx(actions_done=5)).verdict, "refuse")

    def test_freeze_is_never_alone(self):
        self.assertEqual(P.check("A-05", ctx(band="high", stage="approval")).verdict, "propose")
        self.assertEqual(P.check("A-05", ctx(band="low")).verdict, "refuse")

    def test_matrix_priorities(self):
        self.assertEqual(P.handover_priority("T2", "high", ["H-01"]), "P1")          # A10 #3
        self.assertEqual(P.handover_priority("T3", "high", ["H-01", "H-02"]), "P1")  # A10 #10
        self.assertEqual(P.handover_priority("T2", "medium", ["H-03"]), "P2")        # A10 #6
        self.assertEqual(P.handover_priority("T1", "medium", []), "P3")              # A10 #2 notify
        self.assertIsNone(P.handover_priority("T0", "low", []))                      # A10 #1
        self.assertEqual(P.handover_priority("T1", "low", ["H-06"], money_at_risk_now=True), "P1")  # A10 #5


class Risk(unittest.TestCase):
    def test_example3_high_band(self):
        # A10 #3: RM3,000 lost to a safe account an hour ago, mule indicator
        score, band, factors = R.score(P.rules, amount_at_risk=3000, money_left=True, profile={"opened_days_ago": 400},
                                       payee_risk={"mule_indicator": True, "your_previous_payments": 0, "type": "person"},
                                       devices=None, alerts=None, prior_cases=None, impersonation=True, pressure=False, now=None)
        self.assertEqual(band, "high")
        self.assertEqual(score, 2 + 2 + 1 + 2 + 2)

    def test_merchant_mule_ignored(self):
        _, _, factors = R.score(P.rules, amount_at_risk=50, money_left=False, profile={}, payee_risk={"mule_indicator": True, "type": "merchant"},
                                devices=None, alerts=None, prior_cases=None, impersonation=False, pressure=False, now=None)
        self.assertNotIn("mule_indicator", [f["factor"] for f in factors])

    def test_tiers_use_higher_at_boundary(self):
        self.assertEqual(R.tier_of(100, P.rules["tiers"]), "T1")
        self.assertEqual(R.tier_of(1000, P.rules["tiers"]), "T2")
        self.assertEqual(R.tier_of(5000, P.rules["tiers"]), "T3")


class Chain(unittest.TestCase):
    def test_chain_detects_edits(self):
        import audit
        d = pathlib.Path(tempfile.mkdtemp())
        log = audit.AuditLog(path=d / "a.jsonl", anchor_path=d / "an.jsonl", key_path=d / "k.key")
        for i in range(5):
            log.append(case_id="C1", action="x", evidence={"i": i})
        lines = (d / "a.jsonl").read_text().splitlines()
        self.assertIsNone(first_broken_record(lines))
        r = json.loads(lines[2]); r["outcome"] = "changed"; lines[2] = json.dumps(r)
        self.assertEqual(first_broken_record(lines), 3)


if __name__ == "__main__":
    unittest.main(verbosity=1)
