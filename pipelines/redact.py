"""Remove identifying values from AWS events before they become fixtures in a public repo.

CloudTrail records the caller's real public IP and location, account IDs, user names and key
IDs. None of that is needed to test a rule. Each distinct value gets its own stable stand-in
within an export, so "same user, different IP" relationships survive. Non-AWS events pass
through untouched.
"""
import ipaddress
import re

KEY_ID = re.compile(r"\b(AKIA|ASIA|AROA|AIDA|ANPA|AGPA|AIPA)[A-Z0-9]{12,}\b")
ACCOUNT_ID = re.compile(r"(?<![0-9A-Za-z.])\d{12}(?![0-9A-Za-z.])")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
IP = re.compile(r"(?<![\w.:/])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![\w.:])")
SESSION = re.compile(r":assumed-role/[^/\s]+/([^/\s,}]+)$")


class _Redactor:
    def __init__(self) -> None:
        self.seen: dict[str, dict[str, str]] = {}

    def _stand_in(self, kind: str, value: str, make) -> str:
        table = self.seen.setdefault(kind, {})
        return table.setdefault(value, make(len(table) + 1))

    def _ip(self, m: re.Match) -> str:
        try:
            ipaddress.ip_address(m.group())
        except ValueError:
            return m.group()
        return self._stand_in("ip", m.group(), lambda n: f"198.51.100.{n}")

    def text(self, s: str, people: list[str]) -> str:
        for name in people:
            s = re.sub(rf"(?<![\w-]){re.escape(name)}(?![\w-])",
                       self._stand_in("person", name, lambda n: f"lab-admin-{n}"), s)
        s = EMAIL.sub(lambda m: self._stand_in("email", m.group(), lambda n: f"user{n}@example.com"), s)
        s = KEY_ID.sub(lambda m: self._stand_in("key", m.group(), lambda n: f"{m.group(1)}EXAMPLE{n:09d}"), s)
        s = ACCOUNT_ID.sub(lambda m: self._stand_in("account", m.group(), lambda n: str(n) * 12), s)
        return IP.sub(self._ip, s)

    def walk(self, node, people):
        if isinstance(node, dict):
            return {k: self.walk(v, people) for k, v in node.items()}
        if isinstance(node, list):
            return [self.walk(v, people) for v in node]
        return self.text(node, people) if isinstance(node, str) else node


def _strings(node):
    if isinstance(node, dict):
        for v in node.values():
            yield from _strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _strings(v)
    elif isinstance(node, str):
        yield node


def redact_events(events: list[dict]) -> list[dict]:
    """Redact AWS events in a list of _source documents; return a new list."""
    is_aws = lambda e: str((e.get("data_stream") or {}).get("dataset", "")).startswith("aws.")
    # People appear as the session name of an assumed role; find them all before replacing any.
    people = sorted({m.group(1) for e in events if is_aws(e) for s in _strings(e) if (m := SESSION.search(s))},
                    key=len, reverse=True)
    r, out = _Redactor(), []
    for event in events:
        if not is_aws(event):
            out.append(event)
            continue
        event = dict(event)
        event.pop("log", None)                                   # S3 path of the log file
        event["aws"] = {k: v for k, v in event.get("aws", {}).items() if k != "s3"}
        if isinstance(event.get("source"), dict):                # geo and AS describe the real IP
            event["source"] = {k: v for k, v in event["source"].items() if k not in ("geo", "as")}
        out.append(r.walk(event, people))
    return out
