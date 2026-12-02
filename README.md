# DevOps Kit for Herdr (`hdk`)

> **Status: pre-alpha — under construction. Nothing here is ready to install yet.**
> **Durum: pre-alpha — yapım aşamasında. Henüz kurulmaya hazır bir şey yok.**

[English](#english) · [Türkçe](#türkçe)

---

## English

DevOps Kit for Herdr turns the [Herdr](https://herdr.dev) desktop app into a DevOps
control console:

- **Scanned, signed skill library** for Claude Code and other agents, distributed with
  [skillshare](https://github.com/runkids/skillshare). Every third-party skill is scanned
  (NVIDIA SkillSpector, skillshare audit, semgrep) and reviewed before it is added;
  releases are signed with Sigstore.
- **Dashboard inside Herdr**: a local collector gathers CI, error and server status into
  plain JSON files; small widgets show them. Tokens stay in your OS keychain and never
  reach widget code.
- **Guardrails for agents**: deny rules, hooks, a restricted SSH user, read-only by default.
- **Pluggable**: add or remove widgets and data sources; optional monitoring profiles
  (lightweight: Beszel, Dozzle, Gatus, ntfy; full: observer-stack or Prometheus/Grafana).

Nothing is installed on your servers by default and no database is required.

**Unofficial.** This project is not affiliated with or endorsed by Herdr.
"Scanned" does not mean "guaranteed safe": review what you install.

License: [Apache-2.0](LICENSE) · see [NOTICE](NOTICE) and
[THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES.md). Contributions: [CONTRIBUTING](CONTRIBUTING.md)
(DCO sign-off). Security: [SECURITY](SECURITY.md).

---

## Türkçe

DevOps Kit for Herdr, [Herdr](https://herdr.dev) masaüstü uygulamasını bir DevOps
kontrol konsoluna dönüştürür:

- **Taranmış, imzalı skill kütüphanesi**: Claude Code ve diğer agent'lar için,
  [skillshare](https://github.com/runkids/skillshare) ile dağıtılır. Her üçüncü taraf skill
  eklenmeden önce taranır (NVIDIA SkillSpector, skillshare audit, semgrep) ve incelenir;
  sürümler Sigstore ile imzalanır.
- **Herdr içinde dashboard**: yerel bir collector CI, hata ve sunucu durumunu düz JSON
  dosyalarına yazar; küçük widget'lar bunları gösterir. Token'lar işletim sisteminin anahtar
  zincirinde kalır, widget koduna hiç ulaşmaz.
- **Agent korumaları**: deny kuralları, hook'lar, kısıtlı SSH kullanıcısı, varsayılan olarak salt okuma.
- **Eklentili yapı**: widget ve veri kaynakları eklenip çıkarılabilir; isteğe bağlı izleme
  profilleri (hafif: Beszel, Dozzle, Gatus, ntfy; tam: observer-stack veya Prometheus/Grafana).

Varsayılan kurulumda sunucularınıza hiçbir şey kurulmaz ve veritabanı gerekmez.

**Resmi değildir.** Bu proje Herdr ile bağlantılı değildir ve Herdr tarafından onaylanmamıştır.
"Taranmış" "kesin güvenli" demek değildir: kurduğunuz şeyi inceleyin.

Lisans: [Apache-2.0](LICENSE) · [NOTICE](NOTICE) ve
[THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES.md). Katkı: [CONTRIBUTING](CONTRIBUTING.md)
(DCO imzası). Güvenlik: [SECURITY](SECURITY.md).
