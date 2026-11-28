"""iocscan komut satırı.

    iocscan --iocs tehdit.txt --path /var/log
    iocscan --iocs iocs.json --path app.log --json
    iocscan --iocs feeds/*.txt --path . --html rapor.html
    iocscan --iocs iocs.txt --path logs --fail-on-match
    iocscan scan-set --iocs x.txt              # listeyi özetle
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List

from .ioc import TYPE_ORDER, detect_type, refang
from .scan import ScanResult, load_indicators, scan

COLORS = {"high": "\033[91m", "medium": "\033[93m"}
RESET = "\033[0m"


def render_console(res: ScanResult, *, color: bool = True) -> str:
    lines: List[str] = []
    s = res.summary
    if not res.matches:
        lines.append(f"temiz: {s['indicators_loaded']} gösterge, "
                     f"{s['files_scanned']} dosya, {s['mb_scanned']} MB — eşleşme yok")
        return "\n".join(lines)

    for m in res.matches:
        col = COLORS.get("high", "") if color else ""
        rst = RESET if color else ""
        lines.append(f"{col}[EŞLEŞME]{rst} {m.indicator.value}  ({m.indicator.kind})")
        lines.append(f"          {m.path}:{m.line}")
        if m.context:
            lines.append(f"          {m.context[:150]}")
    lines.append("")
    parts = [f"{s['matches']} eşleşme",
             f"{s['unique_indicators_hit']} farklı gösterge"]
    for t in TYPE_ORDER:
        n = s["by_type"].get(t, 0)
        if n:
            parts.append(f"{n} {t}")
    lines.append(" · ".join(parts))
    return "\n".join(lines)


def render_html(res: ScanResult, title: str = "IOC tarama raporu") -> str:
    s = res.summary
    rows = []
    for m in res.matches:
        rows.append(
            f"<tr><td class='mono'>{_esc(m.indicator.value)}</td>"
            f"<td>{_esc(m.indicator.kind)}</td>"
            f"<td class='mono small'>{_esc(m.path)}:{m.line}</td>"
            f"<td class='mono small'>{_esc(m.context[:140])}</td></tr>")
    return f"""<!DOCTYPE html>
<html lang="tr"><head><meta charset="utf-8"><title>{_esc(title)}</title>
<style>
body{{font:14px/1.5 ui-sans-serif,system-ui,-apple-system,sans-serif;background:#0b0f16;color:#d5dee8;margin:0;padding:28px}}
h1{{font-size:20px;margin:0 0 4px}} .sub{{color:#6b7d92;margin-bottom:20px;font-size:13px}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}}
.card{{background:#131b26;border:1px solid #20303f;border-radius:10px;padding:12px 16px;min-width:110px}}
.card .k{{color:#6b7d92;font-size:11px;text-transform:uppercase}}
.card .v{{font-size:22px;font-weight:700;color:#fff}}
table{{width:100%;border-collapse:collapse;background:#131b26;border-radius:10px;overflow:hidden;font-size:13px}}
th{{text-align:left;padding:9px 10px;background:#0f1721;color:#6b7d92;font-size:11px;text-transform:uppercase}}
td{{padding:7px 10px;border-top:1px solid #1b2735;vertical-align:top}}
tr td:first-child{{border-left:3px solid #ff5c5c}}
.mono{{font-family:ui-monospace,Menlo,monospace}} .small{{color:#8fa2b5;font-size:12px}}
</style></head><body>
<h1>{_esc(title)}</h1>
<div class="sub">{s['indicators_loaded']} gösterge · {s['files_scanned']} dosya · {s['mb_scanned']} MB</div>
<div class="cards">
<div class="card"><div class="k">eşleşme</div><div class="v">{s['matches']}</div></div>
<div class="card"><div class="k">farklı gösterge</div><div class="v">{s['unique_indicators_hit']}</div></div>
<div class="card"><div class="k">taranan</div><div class="v">{s['files_scanned']}</div></div>
</div>
<table><thead><tr><th>gösterge</th><th>tür</th><th>konum</th><th>bağlam</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
</body></html>"""


def _esc(s) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def cmd_scan(args) -> int:
    indicators = []
    for listfile in args.iocs:
        try:
            loaded = load_indicators(listfile)
        except (OSError, ValueError) as exc:
            print(f"hata: {listfile}: {exc}", file=sys.stderr)
            return 2
        indicators.extend(loaded)

    if not indicators:
        print("hata: listede geçerli gösterge bulunamadı", file=sys.stderr)
        return 2

    res = scan(args.path or ["."], indicators,
               allow_private=not args.allow_private,
               own_domains=args.own_domain or [],
               own_ips=args.own_ip or [],
               max_matches=args.max_matches,
               exclude=tuple(args.exclude or ()))

    if args.json:
        print(json.dumps({"summary": res.summary,
                          "matches": [m.to_dict() for m in res.matches]},
                         ensure_ascii=False, indent=1))
    else:
        on = sys.stdout.isatty() and not args.no_color
        print(render_console(res, color=on))

    if args.html:
        Path(args.html).write_text(render_html(res, args.title), encoding="utf-8")
        print(f"\nHTML rapor: {args.html}", file=sys.stderr)

    if args.fail_on_match and res.matches:
        print(f"\nhata: {len(res.matches)} IOC eşleşmesi bulundu", file=sys.stderr)
        return 1
    return 0


def cmd_scan_set(args) -> int:
    """Yüklenecek listeyi özetler (doğrulama için)."""
    total = 0
    for listfile in args.iocs:
        items = load_indicators(listfile)
        total += len(items)
        print(f"{listfile}: {len(items)} gösterge")
    print(f"toplam: {total}")
    return 0


def cmd_check(args) -> int:
    """Tek bir değeri sınar: tipi ne, defang mı?"""
    raw = args.value
    fixed = refang(raw)
    kind = detect_type(fixed)
    print(f"girdi  : {raw}")
    if fixed != raw:
        print(f"defang : {fixed}")
    print(f"tip    : {kind or 'tanınmadı'}")
    return 0 if kind else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="iocscan",
                                description="loglarda tehdit göstergesi ara")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="log dosyalarını tara")
    s.add_argument("--iocs", nargs="+", required=True, help="IOC liste dosyaları")
    s.add_argument("--path", nargs="*", help="taranacak dosya/dizinler")
    s.add_argument("--json", action="store_true")
    s.add_argument("--html", help="HTML rapor")
    s.add_argument("--title", default="IOC tarama raporu")
    s.add_argument("--allow-private", action="store_true",
                   help="özel IP'leri de ara (varsayılan: yok say)")
    s.add_argument("--own-domain", nargs="*", default=[],
                   help="beyaz liste alan adları")
    s.add_argument("--own-ip", nargs="*", default=[],
                   help="beyaz liste IP'leri")
    s.add_argument("--max-matches", type=int, default=100_000)
    s.add_argument("--fail-on-match", action="store_true",
                   help="eşleşme varsa çıkış kodu 1")
    s.add_argument("--exclude", nargs="*", default=[],
                   help="glob kalıpları (kendi IOC listelerinizi hariç tutmak için)")
    s.add_argument("--no-color", action="store_true")
    s.set_defaults(func=cmd_scan)

    ss = sub.add_parser("scan-set", help="IOC listesini özetle")
    ss.add_argument("--iocs", nargs="+", required=True)
    ss.set_defaults(func=cmd_scan_set)

    c = sub.add_parser("check", help="tek değeri sına")
    c.add_argument("value")
    c.set_defaults(func=cmd_check)

    args = p.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
