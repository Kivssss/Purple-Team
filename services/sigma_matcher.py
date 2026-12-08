import base64
import ipaddress
import json
import os
import re

_RULES_PATH = os.path.join(os.path.dirname(__file__), "cybercore_rules.json")
with open(_RULES_PATH, "r", encoding="utf-8") as _f:
    CYBERCORE_RULES = json.load(_f)

TACTIC_SLUG_TO_ID = {
    "reconnaissance": "TA0043",
    "resource-development": "TA0042",
    "initial-access": "TA0001",
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege-escalation": "TA0004",
    "defense-evasion": "TA0005",
    "credential-access": "TA0006",
    "discovery": "TA0007",
    "lateral-movement": "TA0008",
    "collection": "TA0009",
    "exfiltration": "TA0010",
    "command-and-control": "TA0011",
    "impact": "TA0040",
}

_TOK_RE = re.compile(r"\(|\)|\b(?:and|or|not|1\s+of|all\s+of)\b|[A-Za-z0-9_*.-]+", re.I)


def _match_value(actual: str, pattern: object, mods: list[str]) -> bool:
    if "cidr" in mods:
        try:
            return ipaddress.ip_address(actual.strip()) in ipaddress.ip_network(str(pattern), strict=False)
        except ValueError:
            return False
    if "base64" in mods or "base64offset" in mods:
        p = base64.b64encode(str(pattern).encode("utf-8")).decode("ascii")
        return p in actual
    a = actual.lower()
    p = str(pattern).lower()
    if "contains" in mods:
        return p in a
    if "startswith" in mods:
        return a.startswith(p)
    if "endswith" in mods:
        return a.endswith(p)
    if "re" in mods:
        return re.search(str(pattern), actual, re.I) is not None
    return a == p


def _match_selection(event: dict, sel: object) -> bool:
    if isinstance(sel, list):
        if any(isinstance(item, dict) for item in sel):
            return any(_match_selection(event, item) for item in sel if isinstance(item, dict))
        haystack = " ".join(str(v).lower() for v in event.values() if v is not None)
        return any(str(kw).lower() in haystack for kw in sel)
    if not isinstance(sel, dict):
        return False
    lower_ev = {str(k).lower(): str(v) for k, v in event.items() if v is not None}
    for key, expected in sel.items():
        parts = str(key).split("|")
        field = parts[0].lower()
        mods = [m.lower() for m in parts[1:]]
        if field not in lower_ev:
            return False
        actual = lower_ev[field]
        vals = expected if isinstance(expected, list) else [expected]
        fn = all if "all" in mods else any
        if not fn(_match_value(actual, v, mods) for v in vals):
            return False
    return True


def _eval_condition(cond: str, results: dict[str, bool]) -> bool:
    tokens = _TOK_RE.findall(cond.strip())
    if not tokens:
        return any(results.values())
    pos = [0]

    def peek() -> str | None:
        return tokens[pos[0]] if pos[0] < len(tokens) else None

    def consume() -> str:
        tok = tokens[pos[0]]
        pos[0] += 1
        return tok

    def parse_or() -> bool:
        val = parse_and()
        while (p := peek()) and p.lower() == "or":
            consume()
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        val = parse_not()
        while (p := peek()) and p.lower() == "and":
            consume()
            rhs = parse_not()
            val = val and rhs
        return val

    def parse_not() -> bool:
        if (p := peek()) and p.lower() == "not":
            consume()
            return not parse_not()
        return parse_atom()

    def parse_atom() -> bool:
        p = peek()
        if p is None:
            return False
        if p == "(":
            consume()
            val = parse_or()
            if peek() == ")":
                consume()
            return val
        low = p.lower()
        if low.startswith("1") and "of" in low:
            consume()
            pat = consume() if peek() else ""
            return _match_quantifier(any, pat)
        if low.startswith("all") and "of" in low:
            consume()
            pat = consume() if peek() else ""
            return _match_quantifier(all, pat)
        consume()
        return results.get(p, False)

    def _match_quantifier(fn, pat: str) -> bool:
        if pat.lower() == "them":
            vals = list(results.values())
        elif pat.endswith("*"):
            prefix = pat[:-1]
            vals = [v for k, v in results.items() if k.startswith(prefix)]
        else:
            vals = [results.get(pat, False)]
        return bool(vals) and fn(vals)

    try:
        return parse_or()
    except IndexError:
        return any(results.values())


def match_event(event: dict, limit: int = 20) -> list[dict]:
    """Match a normalized event against imported CyberCore Sigma rules."""
    hits: list[dict] = []
    for rule in CYBERCORE_RULES:
        sel_res = {name: _match_selection(event, sel) for name, sel in rule["selections"].items()}
        if sel_res and _eval_condition(rule.get("condition", ""), sel_res):
            hits.append(
                {
                    "rule": rule["title"],
                    "severity": rule["level"] if rule["level"] in ("high", "medium", "low", "critical") else "medium",
                    "tactic": TACTIC_SLUG_TO_ID.get(rule["tactic"], "TA0002"),
                    "technique": rule["technique"],
                }
            )
            if len(hits) >= limit:
                break
    return hits
