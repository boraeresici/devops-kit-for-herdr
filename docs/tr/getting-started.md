<!-- SPDX-FileCopyrightText: 2026 Bora Eresici -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Başlangıç Rehberi — DevOps Kit for Herdr (`hdk`)

## 1. İmzayı Doğrula ve Skill'leri Kur
Önce [docs/en/verify.md](../en/verify.md) içindeki `cosign verify-blob` kontrolünü yapın, ardından seçtiğiniz profili kurun:

```sh
sh scripts/install.sh --profile core --expect-release X.Y.Z \
  --manifest ~/hdk-release/release-manifest.json \
  --bundle ~/hdk-release/release-manifest.sigstore.json
skillshare sync
```

## 2. Envanter, Sırlar ve Korumaları Hazırla
```sh
sh scripts/setup.sh --profiles core --backend keychain
# ~/.config/hdk/inventory.yaml dosyasını düzenleyin (SIR YAZMAYIN), sonra onayı yenilemek için setup.sh'ı tekrar çalıştırın.
sh scripts/secrets set --source github --host api.github.com --name token --expires-days 90
sh scripts/secrets set --source sentry --host sentry.io --name token --expires-days 90
```
- `templates/claude-settings.hdk.json` dosyasını `~/.claude/settings.json` içine birleştirin (ayrıntı: [docs/en/guardrails.md](../en/guardrails.md)).
- `templates/ssh/` altındaki salt-okuma (`hdk-ro` / `sec-auditor`) ve donanım anahtarlı yazma (`hdk-rw` / `ops-agent`, `ed25519-sk`) şablonlarını yapılandırın.

## 3. Widget'ları Ekle ve Collector'ı Çalıştır
```sh
for w in widgets/generic/*.yaml; do sh cli/hdk widget add "$w"; done
sh cli/hdk doctor
python3 -E -B collector/core.py run-once --sources vps_sec,ssh_host,github_actions,sentry
```
Fazlı ve onay duraklı kurulum için: `scripts/bootstrap.sh --profiles core`.

## 4. Kurulu Denetim ve Kaldırma
- **Yank / kurcalama denetimi:** `sh scripts/verify.sh --repo hdk --expect-release X.Y.Z --manifest ... --bundle ... --installed --quarantine-yanked`
- **Kaldırma:** skillshare kaynağından `hdk_devops/` klasörünü silip `skillshare sync` çalıştırın; `~/.config/hdk/` ve `~/.local/state/hdk/` dizinlerini kaldırın; anahtar zinciri kayıtlarını `sh scripts/secrets delete ...` ile silin.

## 5. Tehdit Modeli Özeti
- **Tek kullanıcılı masaüstü sınırı:** OS anahtar zinciri ve `0600` dosyalar kazara sızıntıyı önler; aynı OS kullanıcısıyla çalışan zararlı bir sürece karşı mutlak sınır değildir.
- **Gerçek prod sınırı:** sunucu tarafında salt-okuma zorunlu komutlu SSH (`hdk-ro` / `sec-auditor`) ve yazma için dokunuş + PIN isteyen donanım anahtarı (`ed25519-sk`).
- **Tek bakımcı:** tarayan, inceleyen ve imzalayan aynı kişidir; kurduğunuz şeyi inceleyin.
