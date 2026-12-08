#!/usr/bin/env python3
"""Fail the real-destination gate if its test was omitted, skipped or failed."""
import json
import sys

# Each named destination scenario must execute. A passing parent alone can
# otherwise hide a removed test or an accidentally narrowed go test filter.
suites = {
    "TestR1OdooEndToEnd": (
        "T33 reply lost after Odoo created the order: held, then found and committed once",
        "never reached Odoo: fenced and released; a late create is refused",
        "T35 case A: engine restored before a confirmed purchase",
        "T35 case 2: Odoo restored after a fence; the delayed create is refused by BLOCK",
        "T34 case E: Odoo forgot a committed order; a retry never creates a second one",
        "T35 both restored after a commit: rebuilt, committed from CREATE_DONE, blocked and flagged",
        "case C: an order only Odoo knows is rebuilt from the engine's permit",
        "HTTP: dispatch, settle and the recovery endpoints against Odoo",
        "R1-DEF-01: revoke after dispatch never sends; the unsent order is fenced and released",
        "R1-DEF-14: once writes are off, Odoo refuses to start a new create",
        "R1-DEF-20: an order deleted in Odoo is flagged on its own; writes stay on",
        "R1-DEF-13: an order edited or cancelled in Odoo is flagged; it stays committed and writes stay on",
        "decision 1: a taxed order in dozens is created with the exact tax and committed",
        "decision 1: a product tax left out is refused, never dropped",
        "decision 1: a wrong tax amount is refused by Odoo, never adjusted",
        "decision 2: a delivery address changed after dispatch is refused by Odoo and released",
        "decision 2: a delivery address changed before evaluation needs a fresh authorisation",
        "withdrawal after permit creates zero Odoo orders",
    ),
    "TestR1OdooThroughLossProxy": (
        "T33 on the network: Odoo created the order, the reply was dropped; held, then found and committed once",
        "request lost on the network before Odoo: held, fenced and released; no order",
        "reply delayed past the connector timeout: held, then found and committed once",
    ),
}
required = set(suites)
for suite, scenarios in suites.items():
    required.update(f"{suite}/{name.replace(' ', '_')}" for name in scenarios)
passed = set()
for line in open(sys.argv[1], encoding="utf-8"):
    row = json.loads(line)
    if row.get("Action") in ("skip", "fail"):
        raise SystemExit("Real Odoo gate contains a skipped or failed result")
    if row.get("Action") == "pass":
        passed.add(row.get("Test"))
missing = required - passed
if missing:
    raise SystemExit("Missing real Odoo results: " + ", ".join(sorted(missing)))
print(f"Real Odoo recovery gate passed: {len(required) - len(suites)} scenarios across {len(suites)} suites")
