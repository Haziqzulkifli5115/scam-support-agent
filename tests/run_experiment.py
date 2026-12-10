"""Runs the practice sets under one policy configuration and evaluates the result: evidence for change requests.

    python tests/run_experiment.py --label cr001_085 --a04-stage autonomous --threshold 0.85
    python tests/run_experiment.py --label cr001_080 --a04-stage autonomous --threshold 0.80
    python tests/run_experiment.py --label emergency5000 --a04-stage approval --emergency-max 4999

It starts the agent with its own data folder and an experiment copy of the policy (marked EXPERIMENT ONLY; the
approved policy file is never changed), sets the A-04 stage as a recorded human override, runs practice1 and
practice2 with the simulator's run_cases.py and writes runs/<label>.md. The simulator must be running and the
agent must not already be running on AGENT_PORT."""
import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from config import setting  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", required=True)
    ap.add_argument("--a04-stage", default="shadow", choices=["shadow", "approval", "autonomous"])
    ap.add_argument("--threshold", type=float, help="confidence to hold alone (A-04)")
    ap.add_argument("--emergency-max", type=float)
    ap.add_argument("--run-cases", default=str(ROOT.parent / "Capstone4_student" / "run_cases.py"), help="path to the simulator's run_cases.py")
    ap.add_argument("--agent-url", default="http://host.docker.internal:9000", help="the agent as the simulator sees it")
    ap.add_argument("--sets", default="practice1,practice2")
    args = ap.parse_args()

    doc = json.loads((ROOT / "policy" / "policy.json").read_text(encoding="utf-8"))
    base = next(v for v in doc["versions"] if v["version"] == doc["current"])
    exp = json.loads(json.dumps(base))
    exp.update(version=f"exp-{args.label}", approved_by="EXPERIMENT ONLY (practice simulator, not approved)",
               note=f"Experiment {args.label}")
    if args.threshold is not None:
        exp["rules"]["confidence"]["execute_alone_by_action"]["A-04"] = args.threshold
    if args.emergency_max is not None:
        exp["rules"]["emergency_hold"]["max_amount"] = args.emergency_max
        exp["rules"]["limits"]["max_emergency_hold_total_per_customer_per_day"] = max(args.emergency_max, 1000)
    doc["versions"].append(exp)
    doc["current"] = exp["version"]
    exp_dir = ROOT / "runs" / args.label
    if (exp_dir / "data").exists():
        shutil.rmtree(exp_dir / "data")             # each experiment starts from a clean history
    exp_dir.mkdir(parents=True, exist_ok=True)
    policy_file = exp_dir / "policy.json"
    policy_file.write_text(json.dumps(doc, indent=1), encoding="utf-8")

    env = dict(os.environ, DATA_DIR=str(exp_dir / "data"), POLICY_FILE=str(policy_file), RECONCILE_SECONDS="5")
    agent = subprocess.Popen([sys.executable, str(ROOT / "src" / "agent.py")], env=env)
    try:
        time.sleep(2)
        token, port = setting("SIM_TOKEN"), setting("AGENT_PORT", "9000")
        if args.a04_stage != "shadow":
            req = urllib.request.Request(f"http://127.0.0.1:{port}/admin/stage", method="POST",
                                         data=json.dumps({"action": "A-04", "stage": args.a04_stage, "reason": f"experiment {args.label}"}).encode(),
                                         headers={"X-Sim-Token": token, "X-Staff-Role": "Chief Compliance Officer", "Content-Type": "application/json"})
            print(urllib.request.urlopen(req).read().decode()[:200])
        files = []
        for s in args.sets.split(","):
            out = exp_dir / f"{s}.json"
            subprocess.run([sys.executable, args.run_cases, "--agent", args.agent_url, "--set", s, "--concurrency", "20", "--out", str(out)], check=True)
            files.append(str(out))
        time.sleep(8)          # let the reconciler read the last human decisions
    finally:
        agent.terminate()
    subprocess.run([sys.executable, str(ROOT / "tests" / "evaluate.py"), *files, "--md", str(ROOT / "runs" / f"{args.label}.md")], check=True)


if __name__ == "__main__":
    main()
