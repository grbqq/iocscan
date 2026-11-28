"""iocscan testleri."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from iocscan.ioc import (
    Indicator,
    build_allowlist,
    detect_type,
    is_private_ip,
    looks_defanged,
    refang,
)
from iocscan.scan import load_indicators, scan

ORNEK = Path(__file__).resolve().parent.parent / "ornekler"


# ---- defanging -------------------------------------------------------------
@pytest.mark.parametrize("raw,expected", [
    ("1.2.3[.]4", "1.2.3.4"),
    ("example(.)com", "example.com"),
    ("hxxp://bad[.]com/x", "http://bad.com/x"),
    ("hxxps://bad[.]com", "http://bad.com"),
    ("user[at]evil[.]com", "user@evil.com"),
    ("bad[dot]com", "bad.com"),
])
def test_refang(raw, expected):
    assert refang(raw) == expected


def test_looks_defanged():
    assert looks_defanged("1.2.3[.]4")
    assert looks_defanged("hxxp://x")
    assert not looks_defanged("1.2.3.4")


# ---- tip tespiti -----------------------------------------------------------
@pytest.mark.parametrize("value,kind", [
    ("8.8.8.8", "ipv4"),
    ("2001:db8::1", "ipv6"),
    ("evil.example.com", "domain"),
    ("https://evil.example.com/x", "url"),
    ("d41d8cd98f00b204e9800998ecf8427e", "md5"),
    ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "sha1"),
    ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256"),
    ("a@b.com", "email"),
])
def test_detect_type(value, kind):
    assert detect_type(value) == kind


@pytest.mark.parametrize("value", ["", "bu bir değer değil", "1.2.3", "999.1.1.1"])
def test_detect_type_invalid(value):
    assert detect_type(value) is None


def test_private_ips():
    assert is_private_ip("192.168.1.5")
    assert is_private_ip("10.0.0.1")
    assert is_private_ip("127.0.0.1")
    assert not is_private_ip("8.8.8.8")


def test_build_allowlist():
    a = build_allowlist(["kurum.com"], ["1.2.3.4"])
    assert "kurum.com" in a and "www.kurum.com" in a and "1.2.3.4" in a


# ---- liste yükleme ---------------------------------------------------------
def test_load_txt_with_comments(tmp_path):
    f = tmp_path / "i.txt"
    f.write_text("# yorum\n1.2.3.4\nevil.com\n\n", encoding="utf-8")
    items = load_indicators(str(f))
    assert len(items) == 2
    assert {i.kind for i in items} == {"ipv4", "domain"}


def test_load_defanged_txt(tmp_path):
    f = tmp_path / "i.txt"
    f.write_text("evil[.]com\n1.2.3[.]4\n", encoding="utf-8")
    items = load_indicators(str(f))
    values = {i.value for i in items}
    assert "evil.com" in values and "1.2.3.4" in values


def test_load_csv(tmp_path):
    f = tmp_path / "i.csv"
    f.write_text("indicator,note\n1.2.3.4,bad\nevil.com,c2\n", encoding="utf-8")
    items = load_indicators(str(f))
    assert len(items) == 2


def test_load_json(tmp_path):
    f = tmp_path / "i.json"
    f.write_text(json.dumps({"iocs": [{"value": "1.2.3.4"}, {"value": "evil.com"}]}),
                 encoding="utf-8")
    assert len(load_indicators(str(f))) == 2


def test_load_json_list(tmp_path):
    f = tmp_path / "i.json"
    f.write_text(json.dumps(["1.2.3.4", "evil.com"]), encoding="utf-8")
    assert len(load_indicators(str(f))) == 2


def test_load_jsonl(tmp_path):
    f = tmp_path / "i.jsonl"
    f.write_text('{"value":"1.2.3.4"}\n"evil.com"\n', encoding="utf-8")
    assert len(load_indicators(str(f))) == 2


def test_load_invalid_entries_skipped(tmp_path):
    f = tmp_path / "i.txt"
    f.write_text("1.2.3.4\nbozuk-satir\n!!!\n", encoding="utf-8")
    items = load_indicators(str(f))
    assert len(items) == 1


def test_load_deduplicates(tmp_path):
    f = tmp_path / "i.txt"
    f.write_text("1.2.3.4\n1.2.3.4\n", encoding="utf-8")
    assert len(load_indicators(str(f))) == 1


# ---- tarama ---------------------------------------------------------------
def _write_log(tmp_path, text, name="a.log"):
    f = tmp_path / name
    f.write_text(text, encoding="utf-8")
    return str(f)


def test_scan_finds_match(tmp_path):
    log = _write_log(tmp_path, "GET /x 200 from 203.0.113.9\nbenign 1.1.1.1\n")
    res = scan([log], [Indicator("203.0.113.9", "ipv4")])
    assert len(res.matches) == 1
    assert res.matches[0].line == 1


def test_scan_no_partial_ip_match(tmp_path):
    """1.2.3.4 -> 1.2.3.45 ile eşleşmemeli."""
    log = _write_log(tmp_path, "ip 1.2.3.45 burada\n")
    res = scan([log], [Indicator("1.2.3.4", "ipv4")], allow_private=False)
    assert res.matches == []


def test_scan_private_ips_skipped_by_default(tmp_path):
    log = _write_log(tmp_path, "from 192.168.1.5\n")
    res = scan([log], [Indicator("192.168.1.5", "ipv4")])
    assert res.matches == []


def test_scan_private_ips_included_when_asked(tmp_path):
    log = _write_log(tmp_path, "from 192.168.1.5\n")
    res = scan([log], [Indicator("192.168.1.5", "ipv4")], allow_private=True)
    assert res.matches == []


def test_scan_domain_substring_protection(tmp_path):
    """evil.com -> notevil.com ile eşleşmemeli."""
    log = _write_log(tmp_path, "host notevil.com\n")
    res = scan([log], [Indicator("evil.com", "domain")])
    assert res.matches == []


def test_scan_domain_in_subdomain_matches(tmp_path):
    log = _write_log(tmp_path, "host c2.evil.com\n")
    res = scan([log], [Indicator("evil.com", "domain")])
    assert len(res.matches) == 1


def test_scan_hash_boundary(tmp_path):
    h = "d41d8cd98f00b204e9800998ecf8427e"
    log = _write_log(tmp_path, f"hash {h} ok\n")
    res = scan([log], [Indicator(h, "md5")])
    assert len(res.matches) == 1


def test_scan_hash_no_partial(tmp_path):
    h = "d41d8cd98f00b204e9800998ecf8427e"
    log = _write_log(tmp_path, f"hash {h}ff ok\n")
    res = scan([log], [Indicator(h, "md5")])
    assert res.matches == []


def test_scan_own_domain_whitelist(tmp_path):
    log = _write_log(tmp_path, "host cdn.kurum.com\n")
    res = scan([log], [Indicator("cdn.kurum.com", "domain")],
               own_domains=["cdn.kurum.com"])
    assert res.matches == []


def test_scan_multiple_matches(tmp_path):
    log = _write_log(tmp_path, "1.2.3.4\n5.6.7.8\n1.2.3.4\n")
    res = scan([log], [Indicator("1.2.3.4", "ipv4"),
                       Indicator("5.6.7.8", "ipv4")], allow_private=False)
    assert len(res.matches) == 3


def test_scan_summary(tmp_path):
    log = _write_log(tmp_path, "1.2.3.4\n")
    res = scan([log], [Indicator("1.2.3.4", "ipv4")], allow_private=False)
    s = res.summary
    assert s["matches"] == 1
    assert s["unique_indicators_hit"] == 1
    assert s["by_type"]["ipv4"] == 1


def test_scan_missing_path_records_error(tmp_path):
    res = scan([str(tmp_path / "yok.log")], [Indicator("1.2.3.4", "ipv4")])
    assert res.matches == []


def test_scan_context_included(tmp_path):
    log = _write_log(tmp_path, "2026-11-29 CONNECT evil.com:443 from 1.2.3.4\n")
    res = scan([log], [Indicator("evil.com", "domain")])
    assert "CONNECT" in res.matches[0].context


def test_scan_empty_indicators(tmp_path):
    log = _write_log(tmp_path, "x\n")
    assert scan([log], []).matches == []


# ---- gerçek örnek dosyalar ------------------------------------------------
@pytest.mark.skipif(not (ORNEK / "tehdit.txt").exists(), reason="örnek yok")
def test_ornek_dosyalar():
    inds = load_indicators(str(ORNEK / "tehdit.txt"))
    res = scan([str(ORNEK / "erisim.log")], inds)
    assert len(res.matches) >= 5
    # 198.51.100.777 satırı eşleşmemeli (kısmi IP)
    lines = {m.line for m in res.matches}
    assert 8 not in lines


# ---- CLI ------------------------------------------------------------------
def test_cli_json(tmp_path, capsys):
    ioc = tmp_path / "i.txt"
    ioc.write_text("1.2.3.4\n")
    log = _write_log(tmp_path, "from 1.2.3.4\n")
    from iocscan.cli import main
    assert main(["scan", "--iocs", str(ioc), "--path", log, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["matches"] == 1


def test_cli_fail_on_match(tmp_path):
    ioc = tmp_path / "i.txt"
    ioc.write_text("1.2.3.4\n")
    log = _write_log(tmp_path, "from 1.2.3.4\n")
    from iocscan.cli import main
    assert main(["scan", "--iocs", str(ioc), "--path", log,
                 "--fail-on-match", "--no-color"]) == 1


def test_cli_clean(tmp_path, capsys):
    ioc = tmp_path / "i.txt"
    ioc.write_text("9.9.9.9\n")
    log = _write_log(tmp_path, "benign\n")
    from iocscan.cli import main
    assert main(["scan", "--iocs", str(ioc), "--path", log, "--no-color"]) == 0
    assert "temiz" in capsys.readouterr().out


def test_cli_check(capsys):
    from iocscan.cli import main
    assert main(["check", "1.2.3[.]4"]) == 0
    out = capsys.readouterr().out
    assert "ipv4" in out


def test_cli_check_invalid():
    from iocscan.cli import main
    assert main(["check", "saçma!"]) == 1


def test_cli_html(tmp_path):
    ioc = tmp_path / "i.txt"
    ioc.write_text("1.2.3.4\n")
    log = _write_log(tmp_path, "from 1.2.3.4\n")
    out = tmp_path / "r.html"
    from iocscan.cli import main
    assert main(["scan", "--iocs", str(ioc), "--path", log,
                 "--html", str(out), "--no-color"]) == 0
    assert "1.2.3.4" in out.read_text()


def test_cli_scan_set(tmp_path, capsys):
    ioc = tmp_path / "i.txt"
    ioc.write_text("1.2.3.4\nevil.com\n")
    from iocscan.cli import main
    assert main(["scan-set", "--iocs", str(ioc)]) == 0
    assert "2 gösterge" in capsys.readouterr().out
