# Security Policy / Güvenlik Politikası

## English
**Report vulnerabilities privately** via GitHub Security Advisories
("Report a vulnerability" on the repository's Security tab). Do not open public issues
for security problems. Please include affected versions, impact and reproduction steps.

Scope includes: the scanning/signing pipeline, the vendored skill library (a malicious or
vulnerable skill), the collector and secrets handling, Herdr widgets/mods, install and
verify scripts. Findings in upstream third-party skills are reported to their authors;
we publish only the decision (yank/advisory), not exploit details, until fixed.

Known limitations are documented in `docs/en/threat-model.md` (to be written).
This is a single-maintainer project: scanner, reviewer and signer are the same person.

## Türkçe
**Güvenlik açıklarını gizli bildirin**: GitHub Security Advisories (reponun Security
sekmesinde "Report a vulnerability"). Güvenlik sorunları için herkese açık issue açmayın.
Etkilenen sürümleri, etkiyi ve yeniden üretme adımlarını ekleyin.

Kapsam: tarama/imza hattı, kütüphanedeki skill'ler (zararlı veya açıklı skill), collector
ve sır yönetimi, Herdr widget/mod'ları, kurulum ve doğrulama script'leri. Üçüncü taraf
skill'lerdeki bulgular yazarlarına bildirilir; düzeltilene kadar sadece karar (geri çekme
veya duyuru) yayımlanır, istismar ayrıntısı yayımlanmaz.

Bilinen sınırlar `docs/tr/threat-model.md`'de anlatılacak (yazılacak).
Tek bakımcılı bir projedir: tarayan, inceleyen ve imzalayan aynı kişidir.
