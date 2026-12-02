# İçerik hash'i: `hdk-tree-v1`

`library/` altındaki her skill, klasörünün kanonik bir hash'iyle tanımlanır. Hash skill
onaylanınca `library.lock`'a yazılır; `verify` ve `install`, skillshare'e bir şey vermeden
önce yeniden hesaplar. Referans uygulama: `scripts/lib/content_hash.py` (sadece Python
standart kütüphanesi, POSIX: Linux ve macOS). Kesin tanım:
[docs/en/content-hash.md](../en/content-hash.md).

## Kısaca
- Kök klasör symlink izlenmeden açılır; ağaç **klasör dosya tanımlayıcıları üzerinden**
  gezilir (her alt öğe üst klasörün tanımlayıcısına göre açılır). Gezinti sırasında bir
  klasör veya dosya symlink ile değiştirilirse takip edilmez, hata verilir.
- Sadece normal dosya ve klasör. **Symlink (kök dahil), cihaz, FIFO, soket → hata**; hiçbir
  şey sessizce atlanmaz.
- **Ad kuralı:** sadece taşınabilir ASCII `^[A-Za-z0-9_.][A-Za-z0-9_.@+-]*$`; `.` ile biten,
  `.git` (her harf büyüklüğünde) ve Windows'ta ayrılmış adlar (`CON`, `NUL`, `COM1`…) hata.
  Gizli dosyalar (`.env` gibi) dahil. Unicode kullanılmadığı için normalizasyon tablolarına
  bağımlılık yok.
- Büyük/küçük harf duyarsız çakışma (dosya veya klasör) hata.
- Boş klasörler hesaba girmez; **hiç dosya yoksa hata**.
- Satır: `F \0 mod \0 yol \0 sha256 \n` (mod: `x` veya `-`), yolun ASCII baytlarına göre sıralı.
  Sonuç `sha256-tree-v1:<sha256("hdk-tree-v1\n" + satırlar)>`.
- **Sınırlar:** 5.000 dosya, 1.000 klasör, 32 seviye derinlik, dosya başına 10 MiB, toplam
  100 MiB, ad 255, yol 1.024 karakter.
- Dosyalar `O_NOFOLLOW` + `O_NONBLOCK` ile açılır; açılan nesne gezintide görülenle aynı mı
  (`st_dev`, `st_ino`) ve okuma öncesi/sonrası boyut ve mtime aynı mı diye kontrol edilir.
- Algoritma değişirse yeni önek (`sha256-tree-v2`); `verify` tanımadığı öneki reddeder.
