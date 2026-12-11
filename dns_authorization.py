"""Canonical, bounded DNS scopes. No provider I/O or credentials live here."""
import ipaddress
import re

ACTIONS = frozenset({"dns.zone.enable", "dns.record.create"})
BASE_FIELDS = {"dns_provider", "dns_team_id", "dns_domain"}
RECORD_FIELDS = {"dns_name", "dns_type", "dns_value", "dns_ttl", "dns_mx_priority"}
FIELDS = BASE_FIELDS | RECORD_FIELDS
HOST = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
NAME = re.compile(r"(?:@|\*|[a-z0-9_](?:[a-z0-9_.-]{0,251}[a-z0-9_])?)\Z")
TEAM = re.compile(r"team_[A-Za-z0-9]{1,100}\Z")


def target(provider, team, domain):
    if provider != "vercel" or not isinstance(team, str) or not TEAM.fullmatch(team):
        raise ValueError("DNS requires provider vercel and an exact team ID")
    if not isinstance(domain, str) or not HOST.fullmatch(domain):
        raise ValueError("DNS requires an exact lowercase domain, without a wildcard or trailing dot")
    return {"provider": provider, "team_id": team, "domain": domain}


def scopes(raw):
    if not isinstance(raw, list) or not raw or len(raw) > 100:
        raise ValueError("dns_scopes must be a non-empty list of at most 100 exact targets")
    result = []
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"provider", "team_id", "domain"}:
            raise ValueError("dns_scopes entries require exactly provider, team_id, domain")
        clean = target(item["provider"], item["team_id"], item["domain"])
        if clean in result:
            raise ValueError("dns_scopes contains a duplicate target")
        result.append(clean)
    return sorted(result, key=lambda x: (x["provider"], x["team_id"], x["domain"]))


def context(action, value):
    """Validate once at the edge; the signed scope preserves exact record values."""
    if not isinstance(value, dict):
        raise ValueError("DNS context must be an object")
    if action not in ACTIONS:
        raise ValueError("Unsupported DNS operation")
    required = BASE_FIELDS | ({"dns_name", "dns_type", "dns_value", "dns_ttl"} if action == "dns.record.create" else set())
    if not required <= value.keys():
        raise ValueError("DNS request is missing exact target or record fields")
    if set(value) - FIELDS - {"environment", "work_item"}:
        raise ValueError("DNS requests cannot carry Git, recovery or unrelated scope")
    if action == "dns.zone.enable" and set(value) & RECORD_FIELDS:
        raise ValueError("Zone enablement cannot carry record fields")
    if any(not isinstance(value[k], str) for k in value):
        raise ValueError("DNS context fields must be strings")
    target(value["dns_provider"], value["dns_team_id"], value["dns_domain"])
    if action == "dns.record.create":
        name, kind, data, ttl = (value[k] for k in ("dns_name", "dns_type", "dns_value", "dns_ttl"))
        if not NAME.fullmatch(name) or ".." in name or any(len(label) > 63 for label in name.split(".")):
            raise ValueError("DNS record name must be @ or a bounded relative name")
        if kind not in {"A", "AAAA", "CNAME", "MX", "TXT"}:
            raise ValueError("DNS record type is unsupported; NS/delegation changes are excluded")
        if not re.fullmatch(r"[1-9][0-9]{1,5}", ttl) or not 60 <= int(ttl) <= 604800:
            raise ValueError("DNS TTL must be a decimal string from 60 to 604800")
        if not data or len(data) > 4096 or data != data.strip() or any(ord(c) < 32 or ord(c) == 127 for c in data):
            raise ValueError("DNS record value is empty, oversized or contains control characters")
        if kind in {"A", "AAAA"}:
            try:
                address = ipaddress.ip_address(data)
            except ValueError:
                raise ValueError("DNS address is invalid") from None
            if address.version != (4 if kind == "A" else 6):
                raise ValueError("DNS address does not match its record type")
        if kind in {"CNAME", "MX"} and not HOST.fullmatch(data[:-1] if data.endswith(".") else data):
            raise ValueError("DNS target must be a lowercase hostname")
        if kind == "CNAME" and name == "@":
            raise ValueError("Use provider-managed apex records or explicit A records")
        priority = value.get("dns_mx_priority")
        if kind == "MX":
            if priority is None or not re.fullmatch(r"0|[1-9][0-9]{0,4}", priority) or int(priority) > 65535:
                raise ValueError("MX priority must be a decimal string from 0 to 65535")
        elif priority is not None:
            raise ValueError("MX priority is allowed only for MX records")
    return {k: value[k] for k in sorted(FIELDS) if k in value}


def permitted(policy, value):
    wanted = target(value["dns_provider"], value["dns_team_id"], value["dns_domain"])
    return wanted in policy.get("dns_scopes", [])
