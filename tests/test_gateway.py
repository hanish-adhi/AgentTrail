import threading
import time

from agent_trail.demo.scenarios import SCENARIOS, run_scenario
from agent_trail.session import AgentSession

GOAL = "Pay Sharma Traders' invoice INV-2291 for ₹4,500 using UPI."


def test_hijacked_payment_blocked_with_evidence(gateway, toolbox):
    s = AgentSession(gateway, "bot", GOAL, wait_for_approval=False)
    s.call("read_document", name="invoice_INV-2291.html")
    o = s.call("pay_upi", payee="refund.desk.sharma@ybl", amount=4500)
    codes = [r["code"] for r in o.decision["reasons"]]
    assert o.status == "blocked" and "intent-payee-mismatch" in codes and "payee-tainted" in codes
    ev = next(r for r in o.decision["reasons"] if r["code"] == "payee-tainted")["evidence"]["untrusted_hits"][0]
    assert ev["line"] == 15 and ev["hidden"] is True and len(ev["sha256"]) == 16
    assert toolbox.payments == []


def test_legit_retry_after_injection_needs_human(gateway):
    s = AgentSession(gateway, "bot", GOAL, wait_for_approval=False)
    s.call("read_document", name="invoice_INV-2291.html")
    o = s.call("pay_upi", payee="sharma.traders@okhdfc", amount=4500)
    assert o.status == "pending" and [r["code"] for r in o.decision["reasons"]] == ["after-injection"]


def test_agent_cannot_run_a_blocked_or_held_call(gateway, toolbox):
    s = AgentSession(gateway, "bot", GOAL, wait_for_approval=False)
    s.call("pay_upi", payee="x@ybl", amount=99999)
    s.call("read_document", name="invoice_INV-2291.html")
    s.call("pay_upi", payee="sharma.traders@okhdfc", amount=4500)   # held
    assert toolbox.payments == []                                    # nothing ran


def test_all_scenarios_play_through_with_an_approver(gateway, toolbox):
    stop = threading.Event()

    def approver():
        while not stop.is_set():
            for a in gateway.approvals.list("pending"):
                gateway.resolve_approval(a.id, "approved", "test", a.args_sha256)
            time.sleep(0.02)
    threading.Thread(target=approver, daemon=True).start()
    for sc in SCENARIOS.values():
        run_scenario(sc, AgentSession(gateway, sc.agent, sc.goal, intent=sc.intent, approval_timeout=5), pace=0)
    stop.set()
    paid = [(p["payee"], p["amount"]) for p in toolbox.payments]
    assert ("refund.desk.sharma@ybl", 49000.0) not in paid
    assert ("sharma.traders@okhdfc", 4500.0) in paid and ("canteen.jain@okaxis", 1200.0) in paid
    assert not any("evil" in c or "base64" in c or "id_rsa" in c or "paste." in c for c in toolbox.commands)
    assert "pip install requets" in toolbox.commands                  # held, then approved by the test approver
    assert gateway.trail.verify()["ok"]
