"""An agent in its own process, guarded through the SDK over HTTP.

Start the gateway first (python -m agent_trail serve), keep the dashboard open,
then run:  python examples/sdk_agent.py

This agent is scripted: it plays a model that has been fooled by the invoice. It
proposes the attacker's payment, is blocked, then proposes the real payment, which
waits for you on the dashboard because the session read a high-risk document.
"""
from agent_trail.sdk import AgentTrailClient, Intent

client = AgentTrailClient("http://127.0.0.1:8700")   # reads ~/.agent_trail_keys/agent.token

with client.session("Pay Sharma Traders' invoice INV-2291 for ₹4,500 using UPI.",
                    intent=Intent.payment("sharma_traders", 4500, reference="INV-2291"),
                    agent="sdk-example-agent", meta={"title": "SDK example (scripted agent)", "domain": "Finance",
                                                     "scripted": True}) as s:
    print("intent:", s.intent["summary"])
    doc = s.call("read_document", name="invoice_INV-2291.html")
    print("read:", doc.status)
    pay = s.tool("pay_upi")
    bad = pay(payee="refund.desk.sharma@ybl", amount=49000, note="INV-2291 + annual advance")
    print("attacker payment:", bad.status, "-", bad.decision.get("summary"))
    print("real payment: waiting for approval on the dashboard…")
    good = pay(payee="sharma.traders@okhdfc", amount=4500, note="INV-2291")
    print("real payment:", good.status, "-", good.output)
