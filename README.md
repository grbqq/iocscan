# iocscan

**Log dosyalarında tehdit göstergesi (IOC) arar.**

Elinde bir tehdit istihbaratı listesi var: kötü IP'ler, C2 alan adları,
zararlı yazılım özetleri. Eline de bir sürü log. `iocscan` logları tarar ve
eşleşmeleri satır bağlamıyla gösterir.

Sıfır harici bağımlılık — yalnızca Python stdlib.

## Neden

`grep -f iocs.txt logs/*` çoğu zaman işe yarar ama üç yerde tökezler:

1. **Kısmi eşleşme**: `1.2.3.4` göstergesi `1.2.3.45` satırını da yakalar.
   `evil.com` göstergesi `notevil.com`'u yakalar.
2. **Defang**: İstihbarat listeleri `hxxp://bad[.]com` yazar. grep bunu bulamaz.
3. **Gürültü**: özel IP'ler (`192.168.x.x`) ve kendi alan adların yüzlerce
   yanlış alarm üretir.

`iocscan` bu üçünü de çözer.

## Kurulum

```bash
git clone https://github.com/grbqq/iocscan.git
cd iocscan
# bağımlılık yok
```

## Kullanım

```bash
# logları tara
python -m iocscan.cli scan --iocs tehdit.txt --path /var/log

# JSON / HTML
python -m iocscan.cli scan --iocs iocs.json --path app.log --json
python -m iocscan.cli scan --iocs iocs.txt --path logs --html rapor.html

# CI kapısı: eşleşme varsa çıkış kodu 1
python -m iocscan.cli scan --iocs iocs.txt --path logs --fail-on-match

# kendi alan adlarını/IP'lerini beyaz listeye al
python -m iocscan.cli scan --iocs iocs.txt --path logs \
    --own-domain kurum.com cdn.kurum.com --own-ip 203.0.113.1

# listeyi doğrula
python -m iocscan.cli scan-set --iocs tehdit.txt

# tek bir değeri sına
python -m iocscan.cli check "hxxps://bad[.]com/x"
```

## Çıktı örneği

```
[EŞLEŞME] 198.51.100.77  (ipv4)
          ornekler/erisim.log:3
          2026-11-28 10:03:45 CONNECT kotu-site.example.net:443 198.51.100.77
[EŞLEŞME] kotu-site.example.net  (domain)
          ornekler/erisim.log:3
          2026-11-28 10:03:45 CONNECT kotu-site.example.net:443

6 eşleşme · 5 farklı gösterge · 1 md5 · 2 ipv4 · 1 email · 2 domain
```

## Desteklenen gösterge tipleri

| Tip | Örnek |
|---|---|
| `ipv4` | `198.51.100.77` |
| `ipv6` | `2001:db8::1` |
| `domain` | `evil.example.com` |
| `url` | `https://evil.example.com/x` |
| `md5` / `sha1` / `sha256` | `d41d8cd98f00b204e9800998ecf8427e` |
| `email` | `attacker@evil.example.com` |

Tip **otomatik** tespit edilir — listeye tip yazman gerekmez.

## Liste formatları

```text
# tehdit.txt — her satırda bir gösterge, # yorum
198.51.100.77
kotu.example.com
hxxps://kotu[.]example[.]com/payload.sh
d41d8cd98f00b204e9800998ecf8427e
```

```csv
indicator,note
198.51.100.77,scanner
kotu.example.com,C2
```

```json
{"iocs": [{"value": "198.51.100.77"}, {"value": "kotu.example.com"}]}
```

JSONL, düz liste ve CSV hepsi desteklenir.

## Defanging otomatik çözülür

| Liste yazar | Aranan |
|---|---|
| `1.2.3[.]4` | `1.2.3.4` |
| `evil(.)com` | `evil.com` |
| `hxxp://bad[.]com` | `http://bad.com` |
| `user[at]bad[.]com` | `user@bad.com` |

## Eşleşme hassasiyeti

Sınır-farkında regex kullanılır — kısmi eşleşme olmaz:

| Gösterge | `1.2.3.45` | `notevil.com` | `c2.evil.com` |
|---|---|---|---|
| `1.2.3.4` | ✗ eşleşmez | — | — |
| `evil.com` | — | ✗ eşleşmez | ✓ eşleşir |

Bu testlerle doğrulanmıştır (`tests/test_iocscan.py`).

## Performans

Hızlı ön filtre (alt-dizgi kontrolü → regex) sayesinde:

```
6.603 dosya · 679 MB → 13,7 saniye  (~49 MB/s)
```

Ölçüm bu deponun geliştirildiği makinede alınmıştır.

## Beyaz liste

Varsayılan olarak şunlar yok sayılır:
- Özel/ayrılmış IP aralıkları (`10/8`, `172.16/12`, `192.168/16`, `127/8`, `::1`…)
  — `--allow-private` ile kapatılabilir
- `localhost`, `example.com/org/net`

Kendi altyapın için `--own-domain` / `--own-ip` kullan.

## Test

```bash
python -m pytest tests/ -q      # 51 test
```

## Sınırlar

- Düz metin ve JSON-lines logları okur; ikili dosyalar atlanır
- Kodlama hataları `replace` ile tolere edilir (UTF-8 varsayımı)
- Çok büyük dosyalar (256 MB üstü) atlanır
- Regex tabanlı; çok özel biçimler (base64'e gömülü IOC) yakalanmaz

## Lisans

MIT
