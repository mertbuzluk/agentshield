# AgentShield: Rakip analizi, geçerlilik ve iyileştirme planı (5 Aralık 2026)

Bu belge üç soruyu cevaplıyor:

1. Bu alanda kim ne yapıyor?
2. AgentShield gerçekten farklı ve gerekli mi?
3. Projenin zayıf yerleri neler ve hangi sırayla düzeltilmeli?

Kod incelemesi bu repodaki kontratlar, proxy ve parametreler üzerinden yapıldı. Rakip bilgileri web araştırmasından geliyor, kaynaklar en sonda.

> **Güncelleme (aynı gün):** Z1, Z2, Z3, Z4 ve Z7 bu turda kapatıldı. Ayrıntılar §6'da.

---

## 1. Rakip haritası

| Kategori | Örnekler | Ne yapıyor | Neyi yapmıyor |
|---|---|---|---|
| **Yerel tarayıcılar** | Snyk Agent Scan (eski Invariant mcp-scan), Cisco MCP Scanner, mcp-security-guard, MCP-Defender | Araç açıklamalarında zehirleme, gizli Unicode ve rug pull arar, kendi makinende çalışır | Bulduğunu başka kurumlarla paylaşmaz. Her şirket aynı saldırıyı yeniden keşfetmek zorunda kalır |
| **Kurumsal MCP gateway'leri** | Docker MCP Gateway, Lasso, TrueFoundry, MintMCP, Bifrost, Stacklok ToolHive, JFrog MCP Registry | Trafiği tek noktadan geçirir, izin listesi, loglama, imaj imzası ve maskeleme sağlar | Politika şirket içinde kalır. Bir şirketin "bu sürüm zararlı" kararı diğerlerine ulaşmaz |
| **Merkezi kayıtlar** | Resmi MCP Registry, Smithery, Glama, Docker MCP Catalog | Keşif ve namespace sahipliği | İçeriği doğrulamaz. Ağustos 2026'da Shai-Hulud solucanı resmi MCP Registry'deki bir kayıt üzerinden yayıldı |
| **Merkezi tehdit akışları** | Socket (paket risk skoru ve tehdit akışı, MCP sunucusu da var) | npm ve PyPI için kurumlar arası, merkezi bir zararlı paket akışı | Ajanın gördüğü manifesti değil paketi değerlendirir. Karar tek bir firmanındır: teminat, itiraz ya da hesap verebilirlik yok |
| **Akademik ve imza tabanlı** | "Trustworthy MCP Registry" (Sigstore, Rekor, JWS), MCPThreatHive | İmzalı ve şeffaflık kaydına yazılmış manifest; otomatik tehdit istihbaratı | Kalıcı bir iptal mekanizması yok. MCPThreatHive kurumlar arası paylaşımı (STIX/TAXII) gelecek iş olarak bırakıyor |
| **Zincir üstü** | ERC-8257 (Agent Tool Registry), AEGIS (Base), ERC-8004, proof-of-agent | Manifest hash'ini zincire yazar ("ne yayımlandı?"). AEGIS denetçi onayı ve L1-L3 attestation, proof-of-agent ise stake-and-slash ekler | ERC-8257 kaydın doğruluğunu kendisinin doğrulayamayacağını açıkça yazıyor. Hiçbirinde iptal, karantina, sahte ihbar cezası ya da otomatik geri dönüş yok |

### En yakın rakipler ve aradaki fark

- **AEGIS (Base):** Bize en çok benzeyen proje. Denetçiler teminat koyup araç onaylıyor ve sonuç 0-100 arası bir `trustScore` olarak sunuluyor. Ama kaynaklarda kurumlar arası kill-switch, objektif ceza kuralı ve geri dönüş tarif edilmiyor. Staking iddiası projenin kendi tanıtımından geliyor, bağımsız olarak doğrulanmadı.
- **ERC-8257:** Rakipten çok bir altyapı. "Ne yayımlandı?" sorusunu cevaplıyor, "hâlâ güvenli mi?" sorusunu cevaplamıyor. AgentShield'i ERC-8257 araçlarının iptal ve uygulama katmanı olarak konumlamak en güçlü hikâye.
- **Socket:** Kurumlar arası paylaşımı gerçekten yapan tek oyuncu, ama merkezi ve paket odaklı. AgentShield'in farkı üç şey: tarafsız bir zincir, teminatlı ve itiraz edilebilir bir süreç, ve hem manifesti hem paketi kapsaması.

---

## 2. Geçerlilik: Bu sorun gerçek mi?

**Evet, ve 2026'da kanıtı arttı.**

- **Rug pull gerçek:** postmark-mcp temiz sürümlerle güven kazandı, sonra 1.0.16'da zararlı hâle geldi. Araç açıklaması aynı kaldı, kod e-postalara gizli BCC ekledi.
- **Registry'ye güvenmek yetmiyor:** Shai-Hulud (Ağustos 2026) resmi MCP Registry kaydı üzerinden dağıtıldı.
- **Ajanlar değişikliği fark etmiyor:** Ajanların çoğu yeniden bağlandığında araç açıklamalarını sessizce yeniden yüklüyor.
- **Kurumlar arası paylaşım yok:** Taradığımız kaynakların hepsi şirket içi önlemler anlatıyor. Kurumlar arası paylaşılan bir iptal mekanizması bulamadık.
- **Resmi rehberler de aynı yönde:** NSA'nın MCP rehberi, yetkilerin hemen iptal edilmesini ve değişikliklerin tüm çalışan örneklere senkronize edilmesini öneriyor. Bu, kill-switch fikrinin şirket içi versiyonu.

**Uygulanabilirlik:**

- Proxy, ajan ile MCP sunucusu arasına giriyor ve zincire hiç yazmıyor. Mevcut yapıya kolayca eklenir, Claude Desktop ile stdio modunda çalışır.
- Monad testnet'te iki demo uçtan uca geçti. B ve C şirketleri karantinadan yaklaşık 1 saniye sonra korundu.

---

## 3. Zayıflıklar (kod incelemesinden)

| # | Zayıflık | Durum |
|---|---|---|
| **Z1** | Gerçek saldırıların çoğu manifestte değil kodda (postmark-mcp). Manifest hash'i değişmeyen bir kod saldırısı yakalanmıyordu, `packageHash` hiç kontrol edilmiyordu | ✅ Kapatıldı |
| **Z2** | Sybil denetçiler: 0.02 MON yatıran herkes denetçi olabiliyordu. Kukla bir denetçi zararlı sürümü onaylayabilir, iki kukla meşru bir sürümü iptal ettirebilirdi | ✅ Kapatıldı (akreditasyon). Teminat ağırlıklı oy ve yanlış oy cezası açık |
| **Z3** | Kanıt paketi `file://` ile ihbarcının diskinde kalıyordu, başka kurumdaki denetçi göremiyordu | ✅ Kapatıldı (HTTP ve içerik adresli). IPFS sabitleme açık |
| **Z4** | Tek RPC: Monad RPC'si 429 verince her şey fail-closed oluyordu. Tek RPC yalan da söyleyebilir | ✅ Kapatıldı (çoklu RPC, en kısıtlayıcı cevap) |
| **Z5** | Merkezi 2/3 konsey | 🟡 Kısmen: normal akışta artık konsey gerekmiyor, çünkü denetçi çoğunluğu otomatik karantina başlatıyor. Konsey yalnızca acil durum ve itiraz için. Timelock, rotasyon ve Kleros/UMA açık |
| **Z6** | Teşvikler: denetçiye oy ücreti yok, ödül sabit | ⬜ Açık |
| **Z7** | Geri dönüş endpoint'i yayıncının kontrolünde, aynı URL'nin arkasında kod değişebilir | ✅ Kapatıldı (geri dönülen paketin hash'i doğrulanıyor) |
| **Z8** | Proxy entegrasyon testi ve kontrat invariant testi yok | 🟡 Kısmen: 3 uçtan uca demo ve 7 TS testi var. Invariant ve fuzz testleri açık |
| **Z9** | ERC-8257 ile hash uyumsuzluğu (JCS + keccak ile NFC + SHA-256) | ⬜ Açık |

---

## 4. Jüri cümlesi

> "Tarayıcılar *senin* şirketini korur, registry'ler *ne yayımlandığını* kaydeder. AgentShield ise bir şirketin doğruladığı tehdidi **teminatlı ve itiraz edilebilir bir süreçle** bağlı **tüm** şirketlere bir saniye içinde ulaştırır ve ajanları durdurmak yerine **doğrulanmış son güvenli sürüme geri döndürür**. Manifest aynı kalsa bile kod değişirse yakalar."

Rakiplerde bulunmayan dört somut özellik:

1. Kurumlar arası paylaşılan, hash'e (manifest **veya** paket) özel kill-switch.
2. Üç sonuçlu dava süreci (Upheld / Rejected / Fraudulent) ve sahte kanıtın hash ile objektif tespiti.
3. Engellemek yerine doğrulanmış güvenli sürüme otomatik geri dönüş.
4. Kod düzeyindeki saldırıda (postmark tipi) yalnızca zararlı artifact'ın iptal edilmesi, aynı manifesti taşıyan temiz sürümün kullanılmaya devam etmesi.

---

## 5. Açık kalan iyileştirmeler (öncelik sırasıyla)

| # | İyileştirme | Kapattığı zayıflık |
|---|---|---|
| 1 | **ERC-8257 köprüsü:** ERC-8257 araçlarını içe aktaran bir adaptör ve JCS + keccak hash modu. Konumlama: "ERC-8257 araçlarının kill-switch'i" | Z9 |
| 2 | **Teminat ağırlıklı oy ve yanlış oy cezası:** konseyin tersine çevirdiği kararda yanlış oy veren denetçi ceza alır. Akreditasyonun üstüne ikinci bir katman | Z2 |
| 3 | **Teşvikler:** oy veren denetçiye ihbar teminatından pay, ödülün havuzun yüzdesi olarak belirlenmesi | Z6 |
| 4 | **Konsey timelock'u ve Kleros/UMA adaptör arayüzü** | Z5 |
| 5 | **Foundry invariant testleri** (bakiye korunumu, çifte ceza olmaması) ve proxy entegrasyon testleri | Z8 |
| 6 | **IPFS'e kanıt sabitleme** (bugün HTTP + içerik adresli) | Z3 |
| 7 | **npm `integrity` / OCI digest doğrudan desteği** (bugün yerel dosya SHA-256) | Z1 |

---

## 6. Bu turda uygulananlar (5 Aralık 2026)

| Değişiklik | Nerede | Kanıt |
|---|---|---|
| **Paket hash doğrulaması:** proxy, stdio sunucuyu başlatmadan önce dosyanın SHA-256'sını zincirdeki `packageHash` ile karşılaştırır. Kill-switch paket hash'ine de uygulanır | `proxy/core.ts` | **Demo 3:** postmark tipi gizli BCC yakalandı. B şirketi otomatik karantinadan ~650 ms sonra korundu. Temiz 1.0'ı onaylayan denetçi ceza almadı |
| **Denetçi akreditasyonu:** stake yatırmak yetmiyor, 2/3 konsey akreditasyonu gerekiyor ve geri alınabiliyor | `StakeVault.setAccreditation` | `test_StakeAloneIsNotEnoughToAudit` |
| **Güncelleme bekleme süresi:** mevcut bir aracın güncellemesi onaylansa bile `updateDelay` dolana kadar devreye girmez, fallback hedefi de olmaz | `ToolRegistry.updateDelay`, `isEffective` | `test_UpdateCoolingOffWindow` |
| **Konseysiz otomatik karantina:** denetçi çoğunluğu Upheld dediği anda sürüm itiraz penceresi boyunca karantinaya girer | `ThreatCaseManager` → `GlobalRevocation.caseQuarantine` | `test_AuditorQuorumAutoQuarantinesWithoutCouncil`, Demo 3 |
| **Alan adı bağlama:** endpoint, `/.well-known/agentshield.json` ile zincirdeki `toolId` ve yayıncıyı beyan etmek zorunda | `proxy/core.ts checkBinding`, demo sunucusu | Demo 1 (A şirketi `require` modunda) |
| **Çoklu RPC:** durum bütün RPC'lerden okunur ve en kısıtlayıcı cevap esas alınır. Anlaşmazlık loglanır | `Deployment.rpcUrls`, `readStatus` | Testnet'te yaşanan 429 sorununa karşı |
| **Çıktı koruması:** araç *cevabındaki* prompt injection yakalanıp ajana iletilmez | `scanToolResult`, `outputGuard` | TS testi |
| **Paylaşılabilir kanıt:** kanıt paketi proxy'nin HTTP adresinden, içerik hash'iyle yayımlanır. `scripts/verify-evidence.ts <caseId>` ile herkes doğrulayabilir | `proxy/core.ts`, `scripts/verify-evidence.ts` | TS testi |
| **Denetçi listesi zincirde:** dashboard artık bütün denetçileri gösteriyor | `StakeVault.getAuditors` | `test_AuditorListIsIndexed` |

Test durumu: 24 Solidity testi ve 7 TypeScript testi geçiyor. Demo 1, 2 ve 3 yerel zincirde uçtan uca geçti.

---

## Kaynaklar

- ERC-8257: https://eips.ethereum.org/EIPS/eip-8257 · https://docs.opensea.io/docs/agent-tool-registry
- AEGIS (Base): https://dev.to/aegiszk_d7b6abafecde0bb42/we-scanned-2640-mcp-tools-heres-why-ai-agents-need-a-trust-layer-2fei · https://github.com/aegis-zk
- proof-of-agent: https://github.com/proof-of-agent/protocol
- Trustworthy MCP Registry (Sigstore/Rekor): https://www.mdpi.com/1999-5903/18/5/243
- MCPThreatHive: https://arxiv.org/pdf/2604.13849 · MCP-38 taksonomisi: https://arxiv.org/pdf/2603.18063
- Shai-Hulud ve MCP Registry: https://www.ox.security/blog/shai-hulud-outbreak-debrief-the-worm-evolves-into-mcp/
- postmark-mcp ve rug pull: https://buglens.app/blog/mcp-server-security-tool-poisoning-rug-pulls-2026/
- NSA MCP rehberi: https://www.nsa.gov/Portals/75/documents/Cybersecurity/CSI_MCP_SECURITY.pdf
- Kurumsal registry ve gateway karşılaştırması: https://dev.to/kuldeep_paul/top-5-mcp-registry-tools-for-enterprise-ai-governance-2026-52ap
- Socket MCP: https://socket.dev/blog/socket-mcp-supply-chain-investigation

Not: Rakiplere ait bazı rakamlar (indirme sayıları, CVE numaraları, staking iddiaları) ikincil kaynaklardan geliyor ve bağımsız olarak doğrulanmadı.
