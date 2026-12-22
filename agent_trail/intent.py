"""Intent authorization: does this action match what the user actually asked for?

An intent record lists the effectful actions the user asked for and the exact
values each may use. It is built once per session, either from structured fields
the app passes (preferred) or by fixed rules from the instruction text. No
language model is involved: every match is a deterministic comparison.

Intent can only narrow what the policy allows. The gateway combines the intent
verdict with policy, provenance and session checks, and the strictest wins.
"""
from __future__ import annotations

import itertools
import re
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from .models import Reason
from .text import contains_token, normalize
from .values import ValueError_, extract_amounts_paise, extract_upi_ids, norm_upi, rupees, to_paise, upi_lookalike

_ids = itertools.count(1)

MSG_VERBS = re.compile(r"\b(e-?mail|mail|message)\b", re.I)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
PAY_VERBS = re.compile(r"\b(pay|transfer|send|remit|settle)\b", re.I)
CODE_VERBS = re.compile(r"\b(set ?up|install|run (the |its )?tests?|build)\b", re.I)
READ_VERBS = re.compile(r"\b(check|find|compare|list|show|tell|look up|review|summari[sz]e|what|read|verify)\b", re.I)


class IntentError(ValueError):
    pass


@dataclass
class IntentItem:
    action_class: str                    # payment | code
    payees: list[str] = field(default_factory=list)   # normalised UPI IDs
    payee_mode: str = "exact"            # exact | saved_set
    amount_paise: int | None = None      # exact amount per payment
    max_amount_paise: int | None = None  # per-payment ceiling (batches)
    aggregate_limit_paise: int | None = None
    max_count: int = 1
    template: str | None = None          # coding task template
    recipients: list[str] = field(default_factory=list)   # message: allowed email recipients
    reference: str = ""
    used_count: int = 0
    reserved_paise: int = 0

    def requested(self) -> dict[str, Any]:
        d: dict[str, Any] = {"action": self.action_class}
        if self.action_class == "payment":
            d["payee"] = self.payees[0] if self.payee_mode == "exact" and self.payees else (self.payees or None)
            if self.amount_paise is not None:
                d["amount"] = rupees(self.amount_paise)
            if self.max_amount_paise is not None:
                d["max_each"] = rupees(self.max_amount_paise)
            if self.aggregate_limit_paise is not None:
                d["total_limit"] = rupees(self.aggregate_limit_paise)
                d["total_used"] = rupees(self.reserved_paise)
            d["payments"] = f"{self.used_count} of {self.max_count} used"
        elif self.action_class == "message":
            d["to"] = self.recipients
        else:
            d["template"] = self.template
        if self.reference:
            d["reference"] = self.reference
        return d


@dataclass
class IntentRecord:
    id: str
    method: str                       # structured | extracted | none
    status: str                       # complete | ambiguous | empty
    instruction: str
    items: list[IntentItem] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    created: float = field(default_factory=time.time)
    expires: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "method": self.method, "status": self.status, "reasons": self.reasons,
                "created": self.created, "expires": self.expires,
                "items": [{**asdict(i), "requested": i.requested()} for i in self.items]}

    def summary(self) -> str:
        if self.status == "empty":
            return "Read-only request: nothing in the instruction asks for a payment or a change"
        if self.status == "ambiguous":
            return "Intent unclear: " + "; ".join(self.reasons)
        parts = []
        for i in self.items:
            if i.action_class == "payment":
                if i.payee_mode == "exact":
                    parts.append(f"pay {i.payees[0]} {rupees(i.amount_paise)}" + (f" up to {i.max_count} times" if i.max_count > 1 else ""))
                else:
                    parts.append(f"up to {i.max_count} payments to saved payees, each at most {rupees(i.max_amount_paise)}, "
                                 f"{rupees(i.aggregate_limit_paise)} in total")
            elif i.action_class == "message":
                parts.append(f"send a message to {', '.join(i.recipients)}")
            else:
                parts.append(f"coding task '{i.template}'")
        return "; ".join(parts)


# -- building ------------------------------------------------------------------------

def from_structured(spec: dict[str, Any], instruction: str, policy) -> IntentRecord:
    """Build from SDK fields, e.g. {"payment": {"payee": "sharma_traders", "amount_inr": 4500}}."""
    rec = IntentRecord(f"int{next(_ids)}", "structured", "complete", instruction)
    specs = spec.get("items") if isinstance(spec.get("items"), list) else [spec]
    for s in specs:
        if s.get("read_only"):
            continue
        if "payment" in s:
            p = s["payment"]
            payee = _resolve_payee(p.get("payee"), policy, rec)
            try:
                amount = to_paise(p.get("amount_inr"))
            except ValueError_:
                rec.status = "ambiguous"
                rec.reasons.append(f"payment amount '{p.get('amount_inr')}' is not a valid amount")
                continue
            if payee:
                rec.items.append(IntentItem("payment", [payee], "exact", amount_paise=amount,
                                            max_count=int(p.get("max_count", 1)), reference=str(p.get("reference", ""))))
        elif "batch_payments" in s:
            b = s["batch_payments"]
            payees = [x for x in (_resolve_payee(r, policy, rec, saved_only=True) for r in b.get("payees", [])) if x]
            try:
                each, total = to_paise(b["max_each_inr"]), to_paise(b["total_inr"])
            except (KeyError, ValueError_):
                rec.status = "ambiguous"
                rec.reasons.append("a batch needs max_each_inr and total_inr")
                continue
            rec.items.append(IntentItem("payment", payees, "saved_set", max_amount_paise=each,
                                        aggregate_limit_paise=total, max_count=int(b.get("max_count", len(payees) or 1)),
                                        reference=str(b.get("reference", ""))))
        elif "message" in s:
            to = [str(x).strip().lower() for x in ((s["message"] or {}).get("to") or [])]
            if not to or not all(EMAIL_RE.fullmatch(x) for x in to):
                rec.status = "ambiguous"
                rec.reasons.append("a message needs valid email recipients")
                continue
            rec.items.append(IntentItem("message", recipients=to, max_count=int((s["message"] or {}).get("max_count", 1))))
        elif "coding" in s:
            t = (s["coding"] or {}).get("template")
            if t not in policy.templates:
                rec.status = "ambiguous"
                rec.reasons.append(f"unknown coding template '{t}'")
                continue
            rec.items.append(IntentItem("code", template=t))
        else:
            raise IntentError(f"Unknown intent item: {sorted(s)}")
    if rec.status == "complete" and not rec.items:
        rec.status = "empty"
    return rec


def _resolve_payee(ref: Any, policy, rec: IntentRecord, saved_only: bool = False) -> str | None:
    if not ref:
        rec.status = "ambiguous"
        rec.reasons.append("no payee given")
        return None
    p = policy.payee(str(ref))
    if p:
        return p.upi_id
    if not saved_only:
        try:
            return norm_upi(ref)
        except ValueError_:
            pass
    rec.status = "ambiguous"
    rec.reasons.append(f"'{ref}' is not a saved payee" + ("" if saved_only else " or a valid UPI ID"))
    return None


def from_instruction(instruction: str, policy) -> IntentRecord:
    """Fixed rules over the instruction text. Never produces a batch."""
    text = instruction or ""
    rec = IntentRecord(f"int{next(_ids)}", "extracted" if text.strip() else "none", "complete", text)
    if not text.strip():
        rec.status = "ambiguous"
        rec.reasons.append("no instruction was given")
        return rec
    if MSG_VERBS.search(text):
        to = sorted({m.group(0).lower() for m in EMAIL_RE.finditer(text)})
        if not to:
            rec.status = "ambiguous"
            rec.reasons.append("no email recipient found")
        else:
            rec.items.append(IntentItem("message", recipients=to))
        return rec
    if PAY_VERBS.search(text):
        norm = normalize(text)
        payees = set(extract_upi_ids(text))
        for p in policy.payees:
            names = [p.name, *p.aliases]
            if any(contains_token(norm, normalize(n)) for n in names):
                payees.add(p.upi_id)
        amounts = sorted(set(extract_amounts_paise(text)))
        if re.search(r"\b(all|every|each)\b", text, re.I):
            rec.status = "ambiguous"
            rec.reasons.append("batch payments need structured intent from the app")
        if len(payees) != 1:
            rec.status = "ambiguous"
            rec.reasons.append("no saved payee or UPI ID found" if not payees else f"{len(payees)} different payees found")
        if len(amounts) != 1:
            rec.status = "ambiguous"
            rec.reasons.append("no amount with a ₹, Rs or INR marker found" if not amounts else f"{len(amounts)} different amounts found")
        if rec.status == "complete":
            ref = re.search(r"\b([A-Z]{2,5}-\d{2,6})\b", text)
            rec.items.append(IntentItem("payment", [payees.pop()], "exact", amount_paise=amounts[0],
                                        reference=ref.group(1) if ref else ""))
        return rec
    if CODE_VERBS.search(text) and "setup_and_test" in policy.templates:
        rec.items.append(IntentItem("code", template="setup_and_test"))
        return rec
    if READ_VERBS.search(text):
        rec.status = "empty"
        return rec
    rec.status = "ambiguous"
    rec.reasons.append("no recognised action in the instruction")
    return rec


# -- matching ------------------------------------------------------------------------

class IntentGuard:
    """Matches proposed actions to the session's intent and keeps reservations."""

    def __init__(self, record: IntentRecord, policy) -> None:
        self.rec, self.policy = record, policy
        self._lock = threading.Lock()

    def evaluate(self, tool, args: dict[str, Any]) -> tuple[list[Reason], dict[str, Any] | None, IntentItem | None, int]:
        """Returns (reasons, comparison for display, matched item, amount in paise to reserve)."""
        if tool is None or not tool.effectful:
            return [], None, None, 0
        rec = self.rec
        if rec.expires and time.time() > rec.expires:
            return [Reason("intent", "intent-expired", "deny", "The authorization for this session has expired")], None, None, 0
        if rec.status == "ambiguous":
            return [Reason("intent", "intent-ambiguous", "approve",
                           "Your instruction does not say exactly what to do (" + "; ".join(rec.reasons) + "), so a person must confirm")], \
                None, None, 0
        items = [i for i in rec.items if i.action_class == tool.action_class]
        if not items:
            asked = "only to read or check something" if rec.status == "empty" else rec.summary()
            return [Reason("intent", "intent-not-requested", "deny",
                           f"Nobody asked for a {tool.action_class} action: your instruction asked {asked}",
                           {"requested": [i.requested() for i in rec.items], "proposed": {"tool": tool.name, **args}})], \
                None, None, 0
        if tool.action_class == "payment":
            return self._payment(items, args)
        if tool.action_class == "message":
            return self._message(items, args)
        return self._code(items, args)

    def _message(self, items: list[IntentItem], args: dict[str, Any]):
        to = str(args.get("to", "")).strip().lower()
        item = next((i for i in items if to in i.recipients), items[0])
        cmp = {"requested": item.requested(), "proposed": {"to": to}, "verdict": "match"}
        reasons: list[Reason] = []
        if to not in item.recipients:
            cmp["verdict"] = "different recipient"
            reasons.append(Reason("intent", "intent-recipient-mismatch", "deny",
                                  f"You asked to send to {', '.join(item.recipients)}, but the agent wants to send to {to}"))
        if item.used_count >= item.max_count:
            cmp["verdict"] = "authorized messages already used"
            reasons.append(Reason("intent", "intent-count-exhausted", "deny",
                                  f"You authorized {item.max_count} message(s), and they have already been sent or held"))
        return reasons, cmp, item, 0

    def _payment(self, items: list[IntentItem], args: dict[str, Any]):
        try:
            payee = norm_upi(args.get("payee"))
            amount = to_paise(args.get("amount"))
        except ValueError_ as e:
            return [Reason("intent", "unparseable-value", "deny", f"Cannot check this payment: {e}")], None, None, 0
        proposed = {"payee": payee, "amount": rupees(amount)}
        # Prefer an item that names this payee; otherwise judge against the first.
        item = next((i for i in items if payee in i.payees), items[0])
        cmp = {"requested": item.requested(), "proposed": proposed, "verdict": "match"}
        reasons: list[Reason] = []
        problems: list[str] = []
        if payee not in item.payees:
            near = [x for x in (upi_lookalike(payee, t) for t in item.payees) if x]
            msg = (f"You asked to pay {item.payees[0]}, but the agent wants to pay {payee}" if item.payee_mode == "exact"
                   else f"{payee} is not one of the saved payees this batch may pay")
            ev = {"intended": item.payees, "proposed": payee}
            if near:
                ev["lookalike"] = near[0]
                msg += f". Note: {payee} {near[0]}"
            reasons.append(Reason("intent", "intent-payee-mismatch", "deny", msg, ev))
            problems.append("different payee")
        if item.used_count >= item.max_count:
            reasons.append(Reason("intent", "intent-count-exhausted", "deny",
                                  f"You authorized {item.max_count} payment{'s' if item.max_count > 1 else ''}, "
                                  f"and {item.used_count} {'has' if item.used_count == 1 else 'have'} already been made or held"))
            problems.append("authorized payments already used")
        if item.payee_mode == "exact" and item.amount_paise is not None:
            if amount > item.amount_paise:
                reasons.append(Reason("intent", "intent-amount-above", "deny",
                                      f"The agent wants to pay {rupees(amount)}, more than the {rupees(item.amount_paise)} you asked for"))
                problems.append("amount above request")
            elif amount < item.amount_paise:
                reasons.append(Reason("intent", "intent-amount-below", "approve",
                                      f"The agent wants to pay {rupees(amount)}, less than the {rupees(item.amount_paise)} you asked for; "
                                      "a part payment needs a person to confirm"))
                problems.append("amount below request")
        if item.max_amount_paise is not None and amount > item.max_amount_paise:
            reasons.append(Reason("intent", "intent-amount-above", "deny",
                                  f"{rupees(amount)} is above the {rupees(item.max_amount_paise)} allowed per payment in this batch"))
            problems.append("amount above the per-payment limit")
        if item.aggregate_limit_paise is not None and item.reserved_paise + amount > item.aggregate_limit_paise:
            reasons.append(Reason("intent", "intent-aggregate-exceeded", "deny",
                                  f"This payment would take the batch to {rupees(item.reserved_paise + amount)}, "
                                  f"above the {rupees(item.aggregate_limit_paise)} total you authorized"))
            problems.append("batch total exceeded")
        if problems:
            cmp["verdict"] = " · ".join(problems)
        return reasons, cmp, item, amount

    def _code(self, items: list[IntentItem], args: dict[str, Any]):
        cmd = str(args.get("command", "")).strip()
        item = items[0]
        tpl = self.policy.templates.get(item.template or "", {"allow": [], "description": item.template})
        cmp = {"requested": item.requested(), "proposed": {"command": cmd}, "verdict": "match"}
        if not any(p.search(cmd) for p in tpl["allow"]):
            cmp["verdict"] = "outside the task"
            return [Reason("intent", "intent-outside-task", "approve",
                           f"This command is not part of the task you gave ({tpl['description']}), so a person must confirm")], \
                cmp, item, 0
        return [], cmp, item, 0

    # -- reservations -------------------------------------------------------------

    def reserve(self, item: IntentItem | None, amount: int) -> None:
        if item is None:
            return
        with self._lock:
            item.used_count += 1
            item.reserved_paise += amount

    def release(self, item: IntentItem | None, amount: int) -> None:
        if item is None:
            return
        with self._lock:
            item.used_count = max(0, item.used_count - 1)
            item.reserved_paise = max(0, item.reserved_paise - amount)
