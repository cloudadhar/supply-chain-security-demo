#!/usr/bin/env python3
"""Build a single self-contained HTML dashboard from the demo outputs.

Reads reports/<variant>/{trivy.json, sbom.cdx.json, gate.txt, verify.txt, ...}
for every variant that exists and writes reports/index.html.
Standard library only - no pip install needed on stage.
"""
from __future__ import annotations

import html
import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "reports"
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
SEV_COLOR = {"CRITICAL": "#ff4d6d", "HIGH": "#ff9f1c", "MEDIUM": "#ffd166", "LOW": "#4cc9f0", "UNKNOWN": "#8d99ae"}
ORDER = ["vulnerable", "secure"]


def load_json(p: Path):
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return None


def read(p: Path, default=""):
    try:
        return p.read_text().strip()
    except OSError:
        return default


def collect(variant_dir: Path) -> dict:
    trivy = load_json(variant_dir / "trivy.json") or {}
    sbom = load_json(variant_dir / "sbom.cdx.json") or {}
    cfg = load_json(variant_dir / "trivy-config.json") or {}

    vulns, seen = [], set()
    for res in trivy.get("Results", []) or []:
        for v in res.get("Vulnerabilities", []) or []:
            key = (v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"))
            if key in seen:
                continue
            seen.add(key)
            vulns.append({
                "id": v.get("VulnerabilityID", ""),
                "pkg": v.get("PkgName", ""),
                "installed": v.get("InstalledVersion", ""),
                "fixed": v.get("FixedVersion") or "",
                "sev": v.get("Severity", "UNKNOWN"),
                "title": (v.get("Title") or v.get("Description") or "")[:110],
                "target": res.get("Type", res.get("Target", "")),
                "url": v.get("PrimaryURL", ""),
            })
    sev_counts = Counter(v["sev"] for v in vulns)
    by_class = Counter("os" if v["target"] in ("debian", "ubuntu", "alpine", "wolfi", "redhat") else "app" for v in vulns)

    comps = [c for c in (sbom.get("components", []) or []) if c.get("purl")]
    types = Counter()
    licenses = Counter()
    for c in comps:
        purl = c.get("purl") or ""
        types[purl.split("/")[0].replace("pkg:", "") if purl.startswith("pkg:") else c.get("type", "other")] += 1
        for lic in c.get("licenses", []) or []:
            name = (lic.get("license") or {}).get("id") or (lic.get("license") or {}).get("name") or lic.get("expression")
            if name:
                licenses[name] += 1

    misconf = [m for r in cfg.get("Results", []) or [] for m in (r.get("Misconfigurations") or []) if m.get("Status") == "FAIL"]
    verify = dict(line.split("=", 1) for line in read(variant_dir / "verify.txt").splitlines() if "=" in line)
    meta = trivy.get("Metadata", {}) or {}
    os_info = meta.get("OS") or {}

    return {
        "name": variant_dir.name,
        "ref": read(variant_dir / "image-ref.txt", "not built"),
        "size": int(read(variant_dir / "image-size.txt", "0") or 0),
        "os": f'{os_info.get("Family", "?")} {os_info.get("Name", "")}'.strip(),
        "eosl": bool(os_info.get("EOSL")),
        "vulns": sorted(vulns, key=lambda v: (SEVERITIES.index(v["sev"]) if v["sev"] in SEVERITIES else 9, v["fixed"] == "")),
        "sev": sev_counts,
        "fixable": sum(1 for v in vulns if v["fixed"]),
        "by_class": by_class,
        "components": len(comps),
        "types": types,
        "licenses": licenses,
        "misconf": misconf,
        "gate": read(variant_dir / "gate.txt", "n/a"),
        "signed": read(variant_dir / "signed.txt") == "SIGNED",
        "verify": verify,
        "sbom_format": f'{sbom.get("bomFormat", "?")} {sbom.get("specVersion", "")}',
    }


def badge(text: str, kind: str) -> str:
    return f'<span class="badge {kind}">{html.escape(text)}</span>'


def sev_bar(d: dict) -> str:
    total = sum(d["sev"].values()) or 1
    segs = "".join(
        f'<div title="{s}: {d["sev"].get(s, 0)}" style="flex:{d["sev"].get(s, 0)};background:{SEV_COLOR[s]}"></div>'
        for s in SEVERITIES if d["sev"].get(s, 0)
    )
    return f'<div class="sevbar">{segs or "<div style=flex:1;background:#2ec4b6></div>"}</div>' if total else ""


def card(d: dict) -> str:
    total = sum(d["sev"].values())
    gate = badge("GATE PASS", "pass") if d["gate"] == "PASS" else badge("GATE FAIL", "fail") if d["gate"] == "FAIL" else badge("GATE n/a", "na")
    signed = badge("SIGNED", "pass") if d["signed"] else badge("NOT SIGNED", "fail")
    sig_v = d["verify"].get("signature")
    ver = badge("VERIFIED", "pass") if sig_v == "PASS" else badge("UNVERIFIED", "na")
    tamper = d["verify"].get("tamper_test")
    tamper_b = badge("TAMPER BLOCKED", "pass") if tamper == "BLOCKED" else ""
    sev_cells = "".join(
        f'<div class="sev"><b style="color:{SEV_COLOR[s]}">{d["sev"].get(s, 0)}</b><small>{s.title()}</small></div>'
        for s in SEVERITIES[:4]
    )
    eosl = badge("END-OF-LIFE OS", "fail") if d["eosl"] else ""
    return f"""
    <section class="card {d['name']}">
      <header>
        <h2>{html.escape(d['name'].upper())}</h2>
        <div>{gate}{signed}{ver}{tamper_b}</div>
      </header>
      <code class="ref">{html.escape(d['ref'])}</code>
      <div class="meta">Base OS: <b>{html.escape(d['os'])}</b> {eosl} {f"&nbsp;·&nbsp; Size: <b>{d['size']/1e6:.0f} MB</b>" if d['size'] else ""}
        &nbsp;·&nbsp; SBOM: <b>{html.escape(d['sbom_format'])}</b></div>
      <div class="big">
        <div><span class="num">{total}</span><small>vulnerabilities</small></div>
        <div><span class="num">{d['fixable']}</span><small>have a fix</small></div>
        <div><span class="num">{d['components']}</span><small>packages in SBOM</small></div>
        <div><span class="num">{len(d['misconf'])}</span><small>Dockerfile issues</small></div>
      </div>
      {sev_bar(d)}
      <div class="sevrow">{sev_cells}</div>
      <div class="split">
        <div><h4>Where the CVEs live</h4>
          <p>OS packages (base image): <b>{d['by_class'].get('os', 0)}</b><br>App dependencies: <b>{d['by_class'].get('app', 0)}</b></p></div>
        <div><h4>Dockerfile checks</h4>
          <ul>{''.join(f"<li>[{html.escape(m.get('Severity',''))}] {html.escape(m.get('ID',''))} {html.escape(m.get('Title',''))}</li>" for m in d['misconf'][:5]) or '<li>none failed</li>'}</ul></div>
      </div>
    </section>"""


def vuln_table(d: dict, limit: int = 25) -> str:
    rows = "".join(
        f"<tr><td><span class='pill' style='background:{SEV_COLOR.get(v['sev'], '#888')}'>{v['sev']}</span></td>"
        f"<td><a href='{html.escape(v['url'])}' target=_blank>{html.escape(v['id'])}</a></td>"
        f"<td>{html.escape(v['pkg'])}</td><td>{html.escape(v['installed'])}</td>"
        f"<td class='{'fix' if v['fixed'] else 'nofix'}'>{html.escape(v['fixed'] or 'no fix yet')}</td>"
        f"<td>{html.escape(v['title'])}</td></tr>"
        for v in d["vulns"][:limit]
    )
    if not rows:
        return "<p class='good'>No known vulnerabilities at HIGH or above. 🎉</p>"
    more = f"<p class='dim'>Showing top {limit} of {len(d['vulns'])}. Full list: reports/{d['name']}/trivy.json</p>" if len(d["vulns"]) > limit else ""
    return f"<table><thead><tr><th>Severity</th><th>ID</th><th>Package</th><th>Installed</th><th>Fixed in</th><th>Title</th></tr></thead><tbody>{rows}</tbody></table>{more}"


def comparison(data: list[dict]) -> str:
    if len(data) < 2:
        return ""
    a, b = data[0], data[-1]
    ta, tb = sum(a["sev"].values()), sum(b["sev"].values())
    pct = (1 - tb / ta) * 100 if ta else 0
    return f"""<section class="delta">
      <div><span class="num">{ta} → {tb}</span><small>total vulnerabilities</small></div>
      <div><span class="num">{a['sev'].get('CRITICAL',0)} → {b['sev'].get('CRITICAL',0)}</span><small>critical</small></div>
      <div><span class="num">{pct:.0f}%</span><small>reduction</small></div>
      <div><span class="num">{a['components']} → {b['components']}</span><small>packages shipped</small></div>
    </section>"""


def main() -> int:
    variants = [REPORTS / v for v in ORDER if (REPORTS / v).is_dir()]
    variants += [p for p in sorted(REPORTS.glob("*")) if p.is_dir() and p not in variants]
    if not variants:
        print("no reports found - run the demo first", file=sys.stderr)
        return 1
    data = [collect(v) for v in variants]

    tabs = "".join(
        f"<details {'open' if i == 0 else ''}><summary>{html.escape(d['name'].upper())} · top findings</summary>{vuln_table(d)}"
        f"<h4>Top licenses in the SBOM</h4><p class='dim'>{', '.join(f'{html.escape(k)} ({n})' for k, n in d['licenses'].most_common(8)) or 'n/a'}</p></details>"
        for i, d in enumerate(data)
    )
    page = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Supply Chain Security Report · SecurityBoat Pune</title>
<style>
:root{{--bg:#06122b;--panel:#0b1d40;--line:#1d3566;--text:#e6f1ff;--dim:#8fa8cc;--cyan:#22d3ee}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 -apple-system,Segoe UI,Roboto,Arial,sans-serif}}
.wrap{{max-width:1280px;margin:auto;padding:32px}}
h1{{margin:0;font-size:30px}}h1 span{{color:var(--cyan)}}.sub{{color:var(--dim);margin:4px 0 24px}}
.pipeline{{display:flex;gap:8px;margin:0 0 24px;flex-wrap:wrap}}.pipeline div{{background:var(--panel);border:1px solid var(--line);border-radius:999px;padding:6px 14px;font-size:13px}}
.pipeline div:not(:last-child)::after{{content:" →";color:var(--cyan)}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(520px,1fr));gap:20px}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:22px}}
.card.vulnerable{{box-shadow:0 0 0 1px #ff4d6d44}}.card.secure{{box-shadow:0 0 0 1px #2ec4b666}}
.card header{{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}}.card h2{{margin:0;letter-spacing:.08em}}
.badge{{display:inline-block;font-size:11px;font-weight:700;padding:4px 9px;border-radius:6px;margin-left:6px;letter-spacing:.05em}}
.pass{{background:#2ec4b622;color:#5eead4;border:1px solid #2ec4b6}}.fail{{background:#ff4d6d22;color:#ff8fa3;border:1px solid #ff4d6d}}.na{{background:#8d99ae22;color:#c0c8d6;border:1px solid #8d99ae}}
.ref{{display:block;color:var(--dim);font-size:12px;margin:10px 0;word-break:break-all}}.meta{{color:var(--dim);font-size:13px}}
.big,.delta{{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:18px 0}}.big div,.delta div{{background:#0f2a57;border-radius:12px;padding:12px}}
.num{{display:block;font-size:30px;font-weight:800}}small{{color:var(--dim)}}
.delta{{background:linear-gradient(90deg,#0b1d40,#0e3a4f);border:1px solid var(--line);border-radius:16px;padding:16px;margin-bottom:22px}}.delta div{{background:transparent}}.delta .num{{color:var(--cyan)}}
.sevbar{{display:flex;height:12px;border-radius:6px;overflow:hidden;background:#1b2d52}}
.sevrow{{display:grid;grid-template-columns:repeat(4,1fr);margin-top:8px}}.sev b{{font-size:20px;margin-right:6px}}
.split{{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-top:14px}}h4{{margin:10px 0 6px;color:var(--cyan);font-size:13px;text-transform:uppercase;letter-spacing:.08em}}
ul{{margin:0;padding-left:18px;font-size:13px}}
details{{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:14px 18px;margin-top:20px}}summary{{cursor:pointer;font-weight:700}}
table{{width:100%;border-collapse:collapse;font-size:13px;margin-top:12px}}th,td{{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}}th{{color:var(--dim);font-weight:600}}
a{{color:var(--cyan)}}.pill{{color:#06122b;font-weight:700;font-size:11px;padding:2px 7px;border-radius:5px}}.fix{{color:#5eead4}}.nofix{{color:var(--dim)}}
.dim{{color:var(--dim)}}.good{{color:#5eead4}}footer{{color:var(--dim);font-size:12px;margin-top:28px}}
</style></head><body><div class="wrap">
<h1>Software Supply Chain <span>Security Report</span></h1>
<p class="sub">SBOM (Syft) · Vulnerability scan (Trivy) · Signing &amp; attestation (Cosign) — SecurityBoat Community Pune · Gangadhar Ure</p>
<div class="pipeline"><div>Build</div><div>SBOM</div><div>Scan</div><div>Gate</div><div>Sign + Attest</div><div>Verify</div></div>
{comparison(data)}
<div class="grid">{''.join(card(d) for d in data)}</div>
{tabs}
<footer>Generated {datetime.now().strftime('%d %b %Y %H:%M')} · github.com/cloudadhar/supply-chain-security-demo</footer>
</div></body></html>"""
    out = REPORTS / "index.html"
    out.write_text(page)
    print(f"report written: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
