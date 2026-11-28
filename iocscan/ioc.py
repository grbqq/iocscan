"""IOC tipleri, ayrıştırma, defanging ve beyaz liste."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Set

#: Desteklenen IOC tipleri
TYPE_IPV4 = "ipv4"
TYPE_IPV6 = "ipv6"
TYPE_DOMAIN = "domain"
TYPE_URL = "url"
TYPE_MD5 = "md5"
TYPE_SHA1 = "sha1"
TYPE_SHA256 = "sha256"
TYPE_EMAIL = "email"

TYPE_ORDER = [TYPE_SHA256, TYPE_SHA1, TYPE_MD5, TYPE_URL,
              TYPE_IPV4, TYPE_IPV6, TYPE_EMAIL, TYPE_DOMAIN]

# --- doğrulama desenleri ----------------------------------------------------
RE_IPV4 = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
                     r"(?:25[0-5]|2[0-4]\d|1?\d?\d)$")
RE_IPV6 = re.compile(r"^[0-9a-fA-F:]{2,39}$")
RE_MD5 = re.compile(r"^[a-fA-F0-9]{32}$")
RE_SHA1 = re.compile(r"^[a-fA-F0-9]{40}$")
RE_SHA256 = re.compile(r"^[a-fA-F0-9]{64}$")
RE_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")
RE_DOMAIN = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
RE_URL = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://\S+$")


# --- defanging --------------------------------------------------------------
DEFANG_SUBS = [
    (re.compile(r"\[\.\]"), "."),
    (re.compile(r"\(\.\)"), "."),
    (re.compile(r"\[dot\]", re.I), "."),
    (re.compile(r"\{\.\}"), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"hxxps?://", re.I), "http://"),
    (re.compile(r"hXXp", re.I), "http"),
    (re.compile(r"\[at\]", re.I), "@"),
    (re.compile(r"\(at\)", re.I), "@"),
]


def refang(text: str) -> str:
    """Defang edilmiş göstergeyi normale çevirir: 1.2.3[.]4 -> 1.2.3.4"""
    out = text
    for pat, repl in DEFANG_SUBS:
        out = pat.sub(repl, out)
    # hxxp -> http düzeltmesi (https için de)
    out = re.sub(r"^http://www\.", "http://", out, flags=re.I)
    return out


def looks_defanged(text: str) -> bool:
    return any(pat.search(text) for pat, _ in DEFANG_SUBS)


# --- tip tespiti ------------------------------------------------------------
def detect_type(value: str) -> Optional[str]:
    """Bir değerin hangi IOC tipi olduğunu tahmin eder."""
    v = value.strip()
    if not v:
        return None
    if RE_SHA256.match(v):
        return TYPE_SHA256
    if RE_SHA1.match(v):
        return TYPE_SHA1
    if RE_MD5.match(v):
        return TYPE_MD5
    if RE_URL.match(v):
        return TYPE_URL
    if RE_IPV4.match(v):
        return TYPE_IPV4
    if ":" in v and RE_IPV6.match(v):
        try:
            ipaddress.IPv6Address(v)
            return TYPE_IPV6
        except ValueError:
            pass
    if RE_EMAIL.match(v):
        return TYPE_EMAIL
    if RE_DOMAIN.match(v):
        return TYPE_DOMAIN
    return None


@dataclass(frozen=True)
class Indicator:
    """Tek bir IOC."""

    value: str
    kind: str

    @property
    def key(self) -> str:
        return self.value.lower()

    def to_dict(self) -> dict:
        return {"value": self.value, "type": self.kind}


# --- beyaz liste ------------------------------------------------------------
DEFAULT_PRIVATE_NETS = [
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8",
    "::1/128", "fc00::/7", "fe80::/10",
]

#: Her zaman yok sayılan "gürültü" alan adları
DEFAULT_DOMAIN_ALLOW = {
    "localhost", "localhost.localdomain", "example.com", "example.org",
    "example.net", "test.local", "invalid",
}


def is_private_ip(value: str, nets: Sequence[str] = tuple(DEFAULT_PRIVATE_NETS)) -> bool:
    """IP özel/ayrılmış bir aralıkta mı?"""
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    for net in nets:
        try:
            if addr in ipaddress.ip_network(net):
                return True
        except ValueError:
            continue
    return False


def build_allowlist(own_domains: Iterable[str] = (),
                    own_ips: Iterable[str] = (),
                    allow_private: bool = True) -> Set[str]:
    """Yok sayılacak değerlerin kümesini üretir."""
    out: Set[str] = set()
    if allow_private:
        out.update(n for n in DEFAULT_PRIVATE_NETS)
    for d in own_domains:
        d = d.strip().lower()
        if d:
            out.add(d)
            out.add("www." + d)
    for i in own_ips:
        i = i.strip()
        if i:
            out.add(i)
    return out
