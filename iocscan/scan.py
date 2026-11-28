"""IOC listesi yükleme (txt / csv / json / jsonl) ve tarama."""

from __future__ import annotations

import csv
import io
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from .ioc import (
    Indicator,
    TYPE_DOMAIN,
    TYPE_IPV4,
    TYPE_IPV6,
    TYPE_URL,
    build_allowlist,
    detect_type,
    is_private_ip,
    refang,
)


# ---------------------------------------------------------------------------
# liste yükleme
# ---------------------------------------------------------------------------
def load_indicators(path: str, *, refang_values: bool = True) -> List[Indicator]:
    """IOC listesi dosyasını okur; tip otomatik tespit edilir.

    Desteklenen biçimler:
      .txt / .lst : her satırda bir gösterge (# yorum)
      .csv        : ilk sütun gösterge (başlık varsa atlanır)
      .json       : {"indicators": [...]} veya düz liste veya
                    {"iocs": [{"value":..,"type":..}]}
      .jsonl      : her satırda {"value":..} veya düz string
    """
    p = Path(path)
    suffix = p.suffix.lower()
    raw: List[str] = []

    if suffix in (".json",):
        data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        items = data.get("indicators") or data.get("iocs") or data if isinstance(data, dict) else data
        if isinstance(items, dict):
            items = list(items.items())
        for item in items or []:
            if isinstance(item, str):
                raw.append(item)
            elif isinstance(item, dict):
                v = item.get("value") or item.get("indicator") or item.get("ioc")
                if v:
                    raw.append(str(v))
            elif isinstance(item, (list, tuple)) and item:
                raw.append(str(item[0]))
    elif suffix in (".jsonl", ".ndjson"):
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                raw.append(line)
                continue
            if isinstance(obj, str):
                raw.append(obj)
            elif isinstance(obj, dict):
                v = obj.get("value") or obj.get("indicator") or obj.get("ioc")
                if v:
                    raw.append(str(v))
    elif suffix == ".csv":
        text = p.read_text(encoding="utf-8", errors="replace")
        reader = csv.reader(io.StringIO(text))
        for row in reader:
            if not row:
                continue
            cell = row[0].strip()
            if not cell or cell.startswith("#"):
                continue
            if cell.lower() in ("value", "indicator", "ioc", "type"):
                continue
            raw.append(cell)
    else:  # txt / lst / her şey
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            # "ip, Açıklama" gibi satırlarda ilk alanı al
            if "," in line and not line.startswith(("http://", "https://")):
                line = line.split(",", 1)[0].strip()
            raw.append(line)

    out: List[Indicator] = []
    seen: Set[str] = set()
    for r in raw:
        v = refang(r) if refang_values else r
        v = v.strip().strip("\"'").strip()
        if not v or v in seen:
            continue
        kind = detect_type(v)
        if kind is None:
            continue
        seen.add(v)
        out.append(Indicator(value=v, kind=kind))
    return out


# ---------------------------------------------------------------------------
# tarama
# ---------------------------------------------------------------------------
@dataclass
class Match:
    indicator: Indicator
    path: str
    line: int
    context: str

    def to_dict(self) -> dict:
        return {
            "indicator": self.indicator.value, "type": self.indicator.kind,
            "path": self.path, "line": self.line,
            "context": self.context[:200],
        }


@dataclass
class ScanResult:
    matches: List[Match] = field(default_factory=list)
    files_scanned: int = 0
    bytes_scanned: int = 0
    indicators: int = 0
    errors: List[str] = field(default_factory=list)

    @property
    def summary(self) -> dict:
        by_type: Dict[str, int] = {}
        uniq: Set[str] = set()
        for m in self.matches:
            by_type[m.indicator.kind] = by_type.get(m.indicator.kind, 0) + 1
            uniq.add(m.indicator.key)
        return {
            "matches": len(self.matches),
            "unique_indicators_hit": len(uniq),
            "indicators_loaded": self.indicators,
            "by_type": by_type,
            "files_scanned": self.files_scanned,
            "mb_scanned": round(self.bytes_scanned / 1_048_576, 2),
            "errors": len(self.errors),
        }


SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__",
             ".pytest_cache", "dist", "build"}
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz",
              ".tar", ".bz2", ".7z", ".rar", ".exe", ".dll", ".so", ".dylib",
              ".bin", ".woff", ".woff2", ".ttf", ".mp3", ".mp4", ".pyc", ".db"}
MAX_FILE_BYTES = 256 * 1024 * 1024


def _iter_files(paths: Iterable[str]) -> Iterator[str]:
    for p in paths:
        root = Path(p)
        if root.is_file():
            yield str(root)
            continue
        if not root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in filenames:
                fp = Path(dirpath) / name
                if fp.suffix.lower() in BINARY_EXT:
                    continue
                yield str(fp)


def _build_pattern(ind: Indicator) -> "re.Pattern[str]":
    """Gösterge için sınır-farkında regex üretir (kısmi eşleşmeyi önler)."""
    import re as _re
    esc = _re.escape(ind.value)
    if ind.kind in ("md5", "sha1", "sha256"):
        # hex özetler: kelime sınırı yeterli
        return _re.compile(r"(?<![0-9a-fA-F])" + esc + r"(?![0-9a-fA-F])", _re.I)
    if ind.kind == "ipv4":
        # 1.2.3.4 -> 1.2.3.45 ile eşleşmesin
        return _re.compile(r"(?<![\d.])" + esc + r"(?![\d.])")
    if ind.kind == "ipv6":
        return _re.compile(r"(?<![\w:])" + esc + r"(?![\w:])", _re.I)
    if ind.kind == "email":
        return _re.compile(esc, _re.I)
    if ind.kind == "url":
        return _re.compile(esc, _re.I)
    # domain: sub.domain.com içinde de aranmalı, ama xdomain.com'da değil
    return _re.compile(r"(?<![\w\-])" + esc + r"(?![\w\-])", _re.I)


def _is_excluded(path: str, patterns: Sequence[str]) -> bool:
    import fnmatch
    for pat in patterns:
        if fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(os.path.basename(path), pat):
            return True
    return False


def scan(paths: Sequence[str], indicators: Sequence[Indicator], *,
         allow: Optional[Set[str]] = None,
         allow_private: bool = True,
         own_domains: Sequence[str] = (),
         own_ips: Sequence[str] = (),
         max_matches: int = 100_000,
         exclude: Sequence[str] = ()) -> ScanResult:
    """Log dosyalarını IOC'lere karşı tarar."""
    res = ScanResult(indicators=len(indicators))

    # beyaz listeyi filtrele
    allow_set = build_allowlist(own_domains, own_ips, allow_private)
    if allow:
        allow_set |= set(allow)

    active: List[Tuple[Indicator, "re.Pattern[str]", str]] = []
    for ind in indicators:
        if ind.key in allow_set:
            continue
        if allow_private and ind.kind in (TYPE_IPV4, TYPE_IPV6) \
                and is_private_ip(ind.value):
            continue
        if ind.kind == TYPE_DOMAIN and ind.value.lower() in (
                "localhost", "example.com", "example.org", "example.net"):
            continue
        # hızlı ön filtre için küçük harfli değeri de sakla
        active.append((ind, _build_pattern(ind), ind.value.lower()))

    if not active:
        return res

    for fp in _iter_files(paths):
        if exclude and _is_excluded(fp, exclude):
            continue
        try:
            size = os.path.getsize(fp)
            if size > MAX_FILE_BYTES:
                res.errors.append(f"{fp}: dosya çok büyük")
                continue
            res.files_scanned += 1
            res.bytes_scanned += size
            with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                for lineno, line in enumerate(fh, start=1):
                    if not line:
                        continue
                    low = line.lower()
                    for ind, pat, needle in active:
                        # C hızında alt-dizgi kontrolü: çoğu satırı burada ele
                        if needle not in low:
                            continue
                        if pat.search(line):
                            res.matches.append(Match(
                                indicator=ind, path=fp, line=lineno,
                                context=line.strip()[:300]))
                            if len(res.matches) >= max_matches:
                                return res
        except OSError as exc:
            res.errors.append(f"{fp}: {exc}")
    return res
