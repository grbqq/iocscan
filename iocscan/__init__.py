"""iocscan — log dosyalarında tehdit göstergesi (IOC) arar.

Bir tehdit istihbaratı listesi (IP, alan adı, dosya özeti, URL) alır ve
log dosyalarını tarayarak eşleşmeleri raporlar.

Tasarım kararları:
  - desenleri metinde ARAYABİLİR (regex ya da normalleştirilmiş metin)
  - "defang" biçimlerini çözer: 1.2.3[.]4, hxxp://, example[.]com
  - özel IP'leri ve kendi alan adlarını beyaz listeye alır
  - eşleşmeyi satır bağlamıyla gösterir

Sıfır harici bağımlılık (stdlib).
"""

__version__ = "0.1.0"
