#!/usr/bin/env python3
"""Daily builder and validator for Mirage VPN OpenWrt service domain lists.

Aggregates, filters, and validates plain-text domain and subnet feeds from:
  - MetaCubeX/meta-rules-dat (daily build of v2fly/domain-list-community)
  - VPSDance/ai-proxy-rules (curated Core/Realtime AI provider domains)
  - hydraponique/roscomvpn-geosite (category-geoblock-ru)
  - itdoginfo/allow-domains (geoblock & google_ai)
  - RixyPow/netzapret (antigravity)
  - Vendor network docs (OpenAI help center, Claude Code docs, Anthropic Inbound IPs)
  - Curated baseline seeds in seeds/

Every generated file in domains/ is guaranteed to pass Mirage OpenWrt's
normalize() and valid_nets() checks. If an upstream fails or shrinks
suspiciously (>20% drop), the previous committed file in domains/ is kept.
"""
import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import re
import sys
import urllib.request
from http.client import HTTPException
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SEEDS_DIR = (
    ROOT / "seeds"
    if (ROOT / "seeds").is_dir()
    else ROOT.parent / "openwrt/client/files/domains"
)
OUT_DIR = ROOT / "domains"

METACUBEX = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite"
VPSDANCE = "https://raw.githubusercontent.com/VPSDance/ai-proxy-rules/main/rules/loon"
ITDOG = "https://raw.githubusercontent.com/itdoginfo/allow-domains/main"
HYDRAPONIQUE = "https://raw.githubusercontent.com/hydraponique/roscomvpn-geosite/master/data"
RIXYPOW = "https://raw.githubusercontent.com/RixyPow/netzapret/master/config/lists"

OPENAI_VENDOR_URL = "https://help.openai.com/en/articles/9247338-network-recommendations-for-chatgpt-errors-on-web-and-apps"
ANTHROPIC_VENDOR_URL = "https://code.claude.com/docs/en/network-config.md"
ANTHROPIC_IPS_URL = "https://platform.claude.com/docs/en/api/ip-addresses.md"

LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Broad shared infrastructure or general consumer roots that must NEVER be
# added as routing/kill-switch rules from third-party feeds.
NEVER_ROUTE = {
    "google.com",
    "www.google.com",
    "apis.google.com",
    "googleapis.com",
    "storage.googleapis.com",
    "play.googleapis.com",
    "gstatic.com",
    "www.gstatic.com",
    "googleusercontent.com",
    "google",
    "goog",
    "withgoogle.com",
    "gvt1.com",
    "github.com",
    "githubusercontent.com",
    "raw.githubusercontent.com",
    "githubassets.com",
    "cloudflare.com",
    "cloudflare.net",
    "cloudflareinsights.com",
    "amazonaws.com",
    "amazon.com",
    "cloudfront.net",
    "fastly.net",
    "bytedance.map.fastly.net",
    "reddit.map.fastly.net",
    "spotify.map.fastly.net",
    "akamai.net",
    "akamaized.net",
    "azure.com",
    "windows.net",
    "core.windows.net",
    "blob.core.windows.net",
    "azureedge.net",
    "microsoft.com",
    "location.microsoft.com",
    "live.com",
    "officeapps.live.com",
    "odc.officeapps.live.com",
    "msn.com",
    "api.msn.com",
    "assets.msn.com",
    "bing.com",
    "apple.com",
    "icloud.com",
    "jsdelivr.net",
    "cdn.jsdelivr.net",
    "sentry.io",
    "datadoghq.com",
}

OPENAI_SHARED_RE = re.compile(
    r"^(?:challenges\.cloudflare\.com|humb\.apple\.com|js\.stripe\.com|ct\.sendgrid\.net|"
    r"workos\.imgix\.net|intercom\.io|intercomcdn\.com|statsigapi\.net|"
    r"oaisidekickupdates\.blob\.core\.windows\.net|"
    r"[a-z0-9-]+\.(?:workos\.com|workoscdn\.com|intercomcdn\.com|ingest(?:\.us)?\.sentry\.io|"
    r"browser-intake-datadoghq\.com))$"
)
ANTHROPIC_SHARED_RE = re.compile(
    r"^(?:hcaptcha\.com|challenges\.cloudflare\.com|"
    r"browser-intake-us[0-9]+-datadoghq\.com|"
    r"http-intake\.logs\.us[0-9]+\.datadoghq\.com)$"
)


def valid_host(host):
    if not host or len(host) > 253 or "." not in host:
        return False
    return all(LABEL_RE.match(part) is not None for part in host.split("."))


def fetch_text(url, timeout=25, max_bytes=524288):
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "mirage-lists-builder/1.0 (+https://github.com/cmzmozg/mirage-lists)"
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError("response exceeds %d bytes" % max_bytes)
        return data.decode("utf-8", "replace")


def parse_plain_list(text, allow_ru=True):
    """Parse MetaCubeX / itdoginfo / RixyPow / seed domain lists."""
    out = set()
    for raw in text.splitlines():
        line = raw.strip().lower()
        if not line or line.startswith("#"):
            continue
        if line.startswith("+."):
            line = line[2:]
        if not valid_host(line):
            raise ValueError("invalid domain in plain list: %r" % raw)
        if line in NEVER_ROUTE:
            continue
        if not allow_ru and line.endswith(".ru"):
            continue
        out.add(line)
    return out


def parse_vpsdance_loon(text, sections=("Core", "Realtime")):
    """Parse Loon rule list from VPSDance/ai-proxy-rules for selected sections."""
    out = set()
    current_section = "Core"
    allowed = set(sections) if sections is not None else None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            header = line.lstrip("#").strip()
            if header and not header.startswith(("AI Proxy Rules", "http", "Google AI", "OpenAI", "Anthropic", "Perplexity", "xAI", "Copilot")):
                current_section = header
            continue
        if allowed is not None and current_section not in allowed:
            continue
        if line.startswith(("DOMAIN,", "DOMAIN-SUFFIX,")):
            parts = line.split(",")
            if len(parts) >= 2:
                host = parts[1].strip().lower()
                if valid_host(host) and host not in NEVER_ROUTE:
                    out.add(host)
    return out


def parse_geosite_data(text, allow_ru=False):
    """Parse v2fly/hydraponique geosite data file (domain: / full: lines only)."""
    out = set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip().lower()
        if not line:
            continue
        # Attributes like @ads / @cn after space
        token = line.split()[0]
        if token.startswith(("keyword:", "regexp:", "include:")):
            continue
        if token.startswith(("domain:", "full:")):
            host = token.split(":", 1)[1].strip()
        elif ":" not in token:
            host = token
        else:
            continue
        if not valid_host(host) or host in NEVER_ROUTE:
            continue
        if not allow_ru and host.endswith(".ru"):
            continue
        out.add(host)
    return out


def parse_openai_vendor_shared(html_text):
    out = set()
    for chunk in html_text.split("<"):
        if chunk.startswith("p>"):
            val = chunk[2:].strip().lower()
            if val.startswith("*."):
                val = val[2:]
            if valid_host(val) and OPENAI_SHARED_RE.match(val):
                out.add(val)
    if "challenges.cloudflare.com" not in out:
        raise ValueError("openai vendor page missing sentinel challenges.cloudflare.com")
    return out


def parse_anthropic_vendor_shared(md_text):
    out = set()
    for raw in md_text.splitlines():
        line = raw.strip()
        if line.startswith("| `"):
            parts = line.split("`")
            if len(parts) >= 2:
                val = parts[1].strip().lower()
                if val.startswith("*."):
                    val = val[2:]
                if valid_host(val) and ANTHROPIC_SHARED_RE.match(val):
                    out.add(val)
    if "challenges.cloudflare.com" not in out:
        raise ValueError("anthropic vendor page missing sentinel challenges.cloudflare.com")
    return out


def valid_anthropic_cidr(cidr):
    """Match mirage-domains.sh valid_nets(): only Anthropic's own IPv4/IPv6 blocks."""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None
    if str(net) != cidr.lower():
        return None
    if isinstance(net, ipaddress.IPv4Network):
        b1 = ipaddress.IPv4Network("160.79.104.0/21")
        b2 = ipaddress.IPv4Network("153.61.0.0/16")
        if 16 <= net.prefixlen <= 32 and (net.subnet_of(b1) or net.subnet_of(b2)):
            return str(net)
        return None
    b6 = ipaddress.IPv6Network("2607:6bc0::/32")
    if 32 <= net.prefixlen <= 128 and net.subnet_of(b6):
        return str(net)
    return None


def parse_anthropic_inbound_ips(md_text):
    idx = md_text.find("## Inbound IP addresses")
    if idx < 0:
        raise ValueError("Inbound IP addresses section not found")
    rest = md_text[idx + len("## Inbound IP addresses") :]
    next_h2 = rest.find("\n## ")
    section = rest if next_h2 < 0 else rest[:next_h2]
    nets = []
    seen = set()
    for token in re.findall(r"[0-9a-fA-F:.]+/[0-9]{1,3}", section):
        # Ignore explanatory text mentioning the /21 outbound superset.
        if token == "160.79.104.0/21":
            continue
        checked = valid_anthropic_cidr(token)
        if checked and checked not in seen:
            seen.add(checked)
            nets.append(checked)
    if not (1 <= len(nets) <= 32) or not any(":" not in n for n in nets) or not any(":" in n for n in nets):
        raise ValueError("unexpected Anthropic inbound CIDRs: %r" % nets)
    return nets


def prune_subdomains(domains):
    """Drop x.example.com when example.com is already in the same set."""
    s = set(domains)
    out = set()
    for d in s:
        parts = d.split(".")
        if any(".".join(parts[i:]) in s for i in range(1, len(parts) - 1)):
            continue
        out.add(d)
    return out


def validate_domain_set(domains, min_count=2, max_count=4096):
    cleaned = sorted({d.strip().lower() for d in domains if d.strip()})
    if not (min_count <= len(cleaned) <= max_count):
        raise ValueError("domain count %d outside [%d, %d]" % (len(cleaned), min_count, max_count))
    for d in cleaned:
        if not valid_host(d):
            raise ValueError("invalid domain in output: %r" % d)
    return cleaned


def read_existing_lines(path):
    if not path.exists():
        return []
    return [
        l.strip().lower()
        for l in path.read_text(encoding="utf-8").splitlines()
        if l.strip() and not l.strip().startswith("#")
    ]


def write_atomic(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(lines) + "\n"
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    tmp.replace(path)
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def build_all(timeout=25):
    warnings = []
    sources_used = {}

    def pull(group, url, parser, required=False):
        try:
            text = fetch_text(url, timeout=timeout)
            items = parser(text)
            if not items:
                raise ValueError("empty result")
            sources_used.setdefault(group, []).append({"url": url, "count": len(items), "status": "ok"})
            return items
        except (OSError, ValueError, HTTPException) as exc:
            msg = "%s: %s (%s)" % (group, url, exc)
            warnings.append(msg)
            sources_used.setdefault(group, []).append({"url": url, "count": 0, "status": str(exc)})
            if required:
                raise
            return set()

    # 1. Shared dependency lists (.shared)
    for name, url, parser in (
        ("openai.shared", OPENAI_VENDOR_URL, parse_openai_vendor_shared),
        ("anthropic.shared", ANTHROPIC_VENDOR_URL, parse_anthropic_vendor_shared),
    ):
        seed_items = set(read_existing_lines(SEEDS_DIR / name))
        prev_items = set(read_existing_lines(OUT_DIR / name))
        live_items = pull(name, url, parser, required=False)
        merged = prune_subdomains(seed_items | (live_items if live_items else prev_items))
        validated = validate_domain_set(merged, min_count=2, max_count=64)
        write_atomic(OUT_DIR / name, validated)

    shared_exclude = set(read_existing_lines(OUT_DIR / "openai.shared")) | set(
        read_existing_lines(OUT_DIR / "anthropic.shared")
    )

    # 2. Static Anthropic inbound CIDRs (anthropic.net)
    net_name = "anthropic.net"
    seed_nets = [valid_anthropic_cidr(x) for x in read_existing_lines(SEEDS_DIR / net_name)]
    seed_nets = [x for x in seed_nets if x]
    prev_nets = [valid_anthropic_cidr(x) for x in read_existing_lines(OUT_DIR / net_name)]
    prev_nets = [x for x in prev_nets if x]
    try:
        live_nets = parse_anthropic_inbound_ips(fetch_text(ANTHROPIC_IPS_URL, timeout=timeout))
        sources_used[net_name] = [{"url": ANTHROPIC_IPS_URL, "count": len(live_nets), "status": "ok"}]
        final_nets = live_nets
    except (OSError, ValueError, HTTPException) as exc:
        warnings.append("%s: %s (%s)" % (net_name, ANTHROPIC_IPS_URL, exc))
        sources_used[net_name] = [{"url": ANTHROPIC_IPS_URL, "count": 0, "status": str(exc)}]
        final_nets = prev_nets or seed_nets
    if not final_nets:
        raise RuntimeError("no valid CIDRs for anthropic.net")
    write_atomic(OUT_DIR / net_name, final_nets)

    # 3. Main service domain groups (.list)
    specs = {
        "openai": [
            (f"{METACUBEX}/openai.list", parse_plain_list, True),
            (f"{VPSDANCE}/openai.list", lambda t: parse_vpsdance_loon(t, ("Core",)), False),
            (f"{RIXYPOW}/chatgpt.txt", parse_plain_list, False),
        ],
        "anthropic": [
            (f"{METACUBEX}/anthropic.list", parse_plain_list, True),
            (f"{VPSDANCE}/anthropic.list", lambda t: parse_vpsdance_loon(t, ("Core",)), False),
            (f"{RIXYPOW}/claude.txt", parse_plain_list, False),
        ],
        "antigravity": [
            (f"{METACUBEX}/google-deepmind.list", parse_plain_list, True),
            (f"{VPSDANCE}/google-ai.list", lambda t: parse_vpsdance_loon(t, ("Core", "Third-Party")), False),
            (f"{ITDOG}/Services/google_ai.lst", parse_plain_list, False),
            (f"{RIXYPOW}/antigravity.txt", parse_plain_list, False),
        ],
        "perplexity": [
            (f"{METACUBEX}/perplexity.list", parse_plain_list, True),
            (f"{VPSDANCE}/perplexity.list", lambda t: parse_vpsdance_loon(t, ("Core",)), False),
        ],
        "xai": [
            (f"{METACUBEX}/xai.list", parse_plain_list, True),
            (f"{VPSDANCE}/x-ai.list", lambda t: parse_vpsdance_loon(t, ("Core",)), False),
        ],
        "copilot": [
            (f"{METACUBEX}/github-copilot.list", parse_plain_list, True),
            (f"{VPSDANCE}/copilot.list", lambda t: parse_vpsdance_loon(t, ("Core", "Realtime")), False),
        ],
        "ai_all": [
            (f"{METACUBEX}/category-ai-!cn.list", parse_plain_list, True),
        ],
        "geoblock": [
            (f"{ITDOG}/Categories/geoblock.lst", lambda t: parse_plain_list(t, allow_ru=False), True),
            (f"{HYDRAPONIQUE}/category-geoblock-ru", lambda t: parse_geosite_data(t, allow_ru=False), False),
        ],
    }

    built_groups = {}
    for group in ("openai", "anthropic", "antigravity", "perplexity", "xai", "copilot", "ai_all", "geoblock"):
        out_path = OUT_DIR / f"{group}.list"
        seed_domains = set(read_existing_lines(SEEDS_DIR / f"{group}.list"))
        prev_domains = set(read_existing_lines(out_path))
        try:
            merged = set()
            for url, parser, req in specs[group]:
                merged |= pull(group, url, parser, required=req)
            if group == "antigravity":
                merged |= seed_domains
            elif group == "ai_all":
                for sub in ("openai", "anthropic", "antigravity", "perplexity", "xai", "copilot"):
                    merged |= set(built_groups.get(sub, ()))
            # Keep shared third-party hosts in .shared rather than primary kill-switched .list
            if group in ("openai", "anthropic", "ai_all"):
                merged -= (shared_exclude - {"http-intake.logs.us5.datadoghq.com"})

            validated = validate_domain_set(merged, min_count=2, max_count=4096)
            if seed_domains and len(seed_domains & set(validated)) < max(1, len(seed_domains) // 2):
                raise ValueError("less than half of baseline seed domains matched")
            if prev_domains and len(validated) < int(len(prev_domains) * 0.8):
                raise ValueError(
                    "suspicious shrink from %d to %d domains" % (len(prev_domains), len(validated))
                )
            write_atomic(out_path, validated)
            built_groups[group] = validated
        except (OSError, ValueError, HTTPException) as exc:
            msg = "%s: keeping previous list due to error: %s" % (group, exc)
            warnings.append(msg)
            fallback = validate_domain_set(prev_domains or seed_domains)
            write_atomic(out_path, fallback)
            built_groups[group] = fallback

    # 4. Write manifest.json
    files_meta = {}
    for fn in sorted(OUT_DIR.iterdir()):
        if fn.name == "manifest.json" or fn.name.endswith(".tmp") or not fn.is_file():
            continue
        raw_bytes = fn.read_bytes()
        lines = [l for l in raw_bytes.decode("utf-8").splitlines() if l.strip()]
        files_meta[fn.name] = {
            "entries": len(lines),
            "bytes": len(raw_bytes),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        }

    manifest = {
        "updated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": files_meta,
        "sources": sources_used,
        "warnings": warnings,
    }
    manifest_text = json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    (OUT_DIR / "manifest.json").write_text(manifest_text, encoding="utf-8")
    return manifest


def selftest():
    assert valid_host("antigravity-pa.googleapis.com")
    assert not valid_host("-bad.example.com")
    assert not valid_host("bad..example.com")
    assert not valid_host("x" * 64 + ".com")

    p = parse_plain_list("# comment\n+.OpenAI.com\napi.openai.com\ngoogle.com\n")
    assert p == {"openai.com", "api.openai.com"}, p

    loon = """
# AI Proxy Rules
# Core
DOMAIN,aisandbox-pa.googleapis.com
DOMAIN-SUFFIX,antigravity.google
DOMAIN,storage.googleapis.com
# Third-Party
DOMAIN,js.stripe.com
"""
    assert parse_vpsdance_loon(loon, ("Core",)) == {
        "aisandbox-pa.googleapis.com",
        "antigravity.google",
    }

    gs = "domain:4pda.ru\ndomain:adobe.io # c\nkeyword:adobe\nregexp:.*test$\nfull:canva.com\ndomain:apis.google.com\n"
    assert parse_geosite_data(gs, allow_ru=False) == {"adobe.io", "canva.com"}

    md_ips = """
## Outbound IP addresses
160.79.104.0/21
## Inbound IP addresses
The inbound range 160.79.104.0/23 is part of 160.79.104.0/21.
```text
160.79.104.0/23
153.61.224.0/22
2607:6bc0::/48
0.0.0.0/0
1.2.3.0/24
```
## Cloud platforms
10.0.0.0/8
"""
    assert parse_anthropic_inbound_ips(md_ips) == [
        "160.79.104.0/23",
        "153.61.224.0/22",
        "2607:6bc0::/48",
    ]
    assert valid_anthropic_cidr("1.2.3.0/24") is None
    assert valid_anthropic_cidr("0.0.0.0/0") is None
    print("build_lists.py self-test passed")


def main():
    global SEEDS_DIR, OUT_DIR
    ap = argparse.ArgumentParser(description="Build and validate Mirage service domain lists")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--seeds", type=Path, help="directory with baseline seed files")
    ap.add_argument("--out", type=Path, help="output directory for generated files")
    ap.add_argument("--timeout", type=float, default=25.0)
    args = ap.parse_args()
    if args.seeds:
        SEEDS_DIR = args.seeds
    if args.out:
        OUT_DIR = args.out
    if args.selftest:
        selftest()
        return 0
    manifest = build_all(timeout=args.timeout)
    for name, info in manifest["files"].items():
        print("%-20s %5d entries  %6d B  sha256=%s" % (name, info["entries"], info["bytes"], info["sha256"][:16]))
    if manifest["warnings"]:
        print("Warnings (%d):" % len(manifest["warnings"]), file=sys.stderr)
        for w in manifest["warnings"]:
            print("  -", w, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
