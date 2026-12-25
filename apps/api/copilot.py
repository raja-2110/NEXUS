"""Read-only explanations from owner-authorized evidence."""

import json
import os
import re
import time
import httpx

SOURCES = ("dns", "tls", "rdap", "reputation", "phishing")
UNSUPPORTED = (
    "I can only explain risk, evidence, redirects, recent activity and next steps."
)
ADVICE = {
    "embedded_domain": "The familiar name is a subdomain. Check the destination from right to left and use a trusted bookmark.",
    "http": "Avoid entering personal information over unencrypted HTTP.",
    "ip": "Confirm the IP address with the service owner before using it.",
    "userinfo": "Ignore the text before @ and verify the actual hostname.",
    "similar": "Use a trusted bookmark to avoid a lookalike domain.",
    "idna": "Check the internationalized hostname against the official spelling.",
    "listed": "Avoid interacting with this site while you verify the listing independently.",
    "mismatch": "Do not bypass the hostname warning.",
}


def configured():
    return os.getenv("NEXUS_AI_ENABLED") == "1" and bool(os.getenv("NEXUS_AI_KEY"))


def history(db, owner, question):
    where = "owner=?"
    if re.search(r"\b(redirects?|redirected)\b", question):
        where += " AND kind='redirect'"
    elif re.search(r"\balerts?\b", question):
        where += " AND alert IS NOT NULL"
    elif re.search(r"\b(events?|visits?|navigation)\b", question):
        where += " AND kind!='scan'"
    elif re.search(r"\bscans?\b", question):
        where += " AND kind='scan'"
    if re.search(r"\b(high[ -]risk|risky)\b", question):
        where += " AND score>=50"
    args = [owner]
    now = time.time()
    if "today" in question:
        args.append(int(now) // 86400 * 86400)
    elif "24 hours" in question:
        args.append(now - 86400)
    elif "7 days" in question:
        args.append(now - 7 * 86400)
    if len(args) > 1:
        where += " AND received>=?"
    order = "score DESC,seq DESC" if "highest" in question else "seq DESC"
    rows = db.execute(
        f"SELECT id,count(*) OVER() AS total FROM records WHERE {where} ORDER BY {order} LIMIT 3",
        tuple(args),
    ).fetchall()
    return [r["id"] for r in rows], rows[0]["total"] if rows else 0


def prioritize(items, choices):
    # Only select among locally grounded actions. Never render provider prose.
    payload = [
        dict(
            score=i["score"],
            signals=[r["code"] for r in i["reasons"]],
            checks={k: v["status"] for k, v in i["facts"].items()},
        )
        for i in items
    ]
    body = dict(
        model=os.getenv("NEXUS_AI_MODEL", "gpt-4o-mini"),
        max_completion_tokens=20,
        messages=[
            dict(
                role="system",
                content="Choose the most important caution. Return only one allowed code.",
            ),
            dict(
                role="user", content=json.dumps(dict(allowed=choices, evidence=payload))
            ),
        ],
    )
    with httpx.stream(
        "POST",
        "https://api.openai.com/v1/chat/completions",
        headers={
            "Authorization": "Bearer " + os.environ["NEXUS_AI_KEY"],
            "Accept-Encoding": "identity",
        },
        json=body,
        timeout=4,
        trust_env=False,
        follow_redirects=False,
    ) as response:
        response.raise_for_status()
        deadline = time.monotonic() + 4
        raw = bytearray()
        for chunk in response.iter_raw():
            if time.monotonic() > deadline or len(raw) + len(chunk) > 16384:
                raise ValueError()
            raw.extend(chunk)
    code = json.loads(raw)["choices"][0]["message"]["content"].strip()
    if code not in choices:
        raise ValueError()
    return code


def answer(items, question, total=None, external=False):
    lines = []
    if total is not None:
        window = (
            "today (UTC)"
            if "today" in question
            else "in the last 24 hours"
            if "24 hours" in question
            else "in the last 7 days"
            if "7 days" in question
            else "in retained history"
        )
        lines.append(
            f"{total} matching {'record' if total == 1 else 'records'} {window}. Showing {len(items)}."
        )
    elif len(items) == 2:
        delta = items[0]["score"] - items[1]["score"]
        lines.append(
            f"[1] and [2] have equal risk scores."
            if not delta
            else f"[{1 if delta > 0 else 2}] scored {abs(delta)} points higher than [{2 if delta > 0 else 1}]."
        )
    actions = {}
    for n, item in enumerate(items, 1):
        reasons = (
            ", ".join(f"{r['text']} (+{r['points']})" for r in item["reasons"])
            or "No scored indicators"
        )
        checks = []
        for name in SOURCES:
            fact = item["facts"].get(name, {})
            status = fact.get("status", "not requested")
            checks.append(f"{name} {status}")
            if status in (
                "stale",
                "unavailable",
                "pending",
                "disabled",
                "blocked",
                "unsupported",
            ):
                lines.append(
                    f"[{n}] {name.upper()} is {status}. Current evidence is incomplete."
                )
            if name == "phishing" and status == "match":
                lines.append(
                    f"[{n}] Phishing.Database lists this exact hostname. Avoid entering information. A current match is strong warning evidence; a historical assessment may use an older scoring policy."
                )
            if status == "no_match":
                lines.append(
                    f"[{n}] No feed listing was found. This does not establish safety."
                )
            age_requested = name == "rdap" and re.search(
                r"\b(domain age|how old|registered|registration)\b", question
            )
            if age_requested and not fact:
                lines.append(
                    f"[{n}] Domain age is unknown. Select RDAP on a new scan to request registration dates."
                )
            if (
                name in question
                or age_requested
                or (name == "tls" and "certificate" in question)
            ):
                if fact.get("detail"):
                    lines.append(
                        f"[{n}] {name.upper()} observation ({fact.get('observed', 'unknown time')}) · {fact['detail'][:250]}"
                    )
        lines.append(
            f"[{n}] {item['target']} · {item['score']}/100. {reasons}. Coverage {item['coverage']}. {', '.join(checks)}. {item['kind']} · {item['observed']}"
        )
        if item["origin"]:
            lines.append(
                f"[{n}] Browser redirect from {item['origin']} to {item['target']}."
            )
        if item["alert"]:
            lines.append(f"[{n}] Alert status · {item['alert']}.")
        for reason in sorted(item["reasons"], key=lambda r: -r["points"]):
            if reason["code"] in ADVICE:
                actions.setdefault(reason["code"], n)
    mode = "local"
    if external and actions:
        try:
            code = prioritize(items, list(actions))
            actions = {code: actions[code], **actions}
            mode = "AI prioritized"
        except (
            httpx.HTTPError,
            ValueError,
            KeyError,
            IndexError,
            TypeError,
            AttributeError,
        ):
            mode = "local fallback"
    for code, n in actions.items():
        lines.append(f"[{n}] {ADVICE[code]}")
    if items:
        lines.append(
            "Page contents were not checked. No score proves safety. Verify the domain independently before sharing information."
        )
    return dict(answer="\n".join(lines), citations=[i["id"] for i in items], mode=mode)
