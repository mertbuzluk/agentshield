# AgentShield: Rakip analizi, geçerlilik ve iyileştirme planı (5 Aralık 2026)

Bu belge üç soruyu cevaplıyor:

1. Bu alanda kim ne yapıyor?
2. AgentShield gerçekten farklı ve gerekli mi?
3. Projenin zayıf yerleri neler ve hangi sırayla düzeltilmeli?

Kod incelemesi bu repodaki kontratlar, proxy ve parametreler üzerinden yapıldı. Rakip bilgileri web araştırmasından geliyor, kaynaklar en sonda.

> **Güncelleme (aynı gün):** Z1-Z10 kapatıldı veya büyük ölçüde kapatıldı. Ayrıntılar §6, §7 ve §8'de. Kalanlar §5'te.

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
| **Z2** | Sybil denetçiler: 0.02 MON yatıran herkes denetçi olabiliyordu. Kukla bir denetçi zararlı sürümü onaylayabilir, iki kukla meşru bir sürümü iptal ettirebilirdi | ✅ Kapatıldı: akreditasyon + her oyda kilitlenen oy teminatı ve nihai karara ters oy verene ceza (Kleros tarzı tutarlılık). Teminat ağırlığı bilerek yok: akreditasyon varken ağırlık balinaya güç verir |
| **Z3** | Kanıt paketi `file://` ile ihbarcının diskinde kalıyordu, başka kurumdaki denetçi göremiyordu | ✅ Kapatıldı (HTTP ve içerik adresli). IPFS sabitleme açık |
| **Z4** | Tek RPC: Monad RPC'si 429 verince her şey fail-closed oluyordu. Tek RPC yalan da söyleyebilir | ✅ Kapatıldı (çoklu RPC, en kısıtlayıcı cevap) |
| **Z5** | Merkezi 2/3 konsey | ✅ Büyük ölçüde kapatıldı: normal akışta konsey yok (denetçi çoğunluğu otomatik karantina). İtirazlar artık değiştirilebilir bir **ERC-792 hakemine** gidiyor (Kleros ile uyumlu arayüz). Varsayılan hakem konsey, ama **açık zaman kilidinin** arkasında: karar önce kuyruğa girer, herkes görür, süre dolmadan uygulanamaz, üye onayını geri çekebilir. **Konsey üyeliği de zaman kilitli:** bir üye ancak 2/3 onay ve **2 günlük açık bekleme süresi** sonunda değiştirilebilir (`SecurityCouncil.confirmRotation` / `executeRotation`); herkes değişikliği önceden görür. **Akreditasyon da artık konseyde değil:** yeni denetçiyi akredite 2 denetçi kendi teminatını (`sponsorBond`) kilitleyerek kefil olur, 2 günlük açık bekleme sonunda herkes kesinleştirebilir (`sponsorAuditor` / `finalizePeerAccreditation`). Kefil olunan denetçi 30 gün içinde ceza alırsa kefillerin teminatı ödül havuzuna gider. Konseyin rolü ilk denetçileri başlatmak ve veto etmek |
| **Z6** | Teşvikler: denetçiye oy ücreti yok, ödül sabit | ✅ Kapatıldı: nihai kararla tutarlı oy veren denetçi teminatını geri alır + havuzdan ödül alır, itirazda hakemin bozduğu oyun teminatı havuza gider. **İtiraz olmayan davada azınlıkta kalan dürüst denetçi ceza almaz** (teminatı geri, ödül yok): ceza sadece hakemin bozduğu oya. Böylece denetçiler çoğunluğa uymaya (sürü davranışı) itilmez. Havuz bozulan oylar, kaybedilen itirazlar ve sahte ihbarlarla kendini besler |
| **Z7** | Geri dönüş endpoint'i yayıncının kontrolünde, aynı URL'nin arkasında kod değişebilir | ✅ Kapatıldı (geri dönülen paketin hash'i doğrulanıyor) |
| **Z8** | Proxy entegrasyon testi ve kontrat invariant testi yok | ✅ Büyük ölçüde kapatıldı: kasa için **invariant testi** (rastgele işlem dizilerinde kasadaki her wei birine ya da ödül havuzuna kayıtlı; para yaratılmıyor, kaybolmuyor) ve **fuzz testleri** (ceza kilitli tutarı aşamaz, ödül havuzu aşamaz), 256'şar deneme. 4 uçtan uca demo var. Kalan: proxy entegrasyon testleri |
| **Z9** | ERC-8257 ile hash uyumsuzluğu (JCS + keccak ile NFC + SHA-256) | ✅ Kapatıldı: proxy `hashScheme: "erc8257"` ile keccak256(JCS) hesaplar, kanıt paketi de bu şemayla doğrulanır. ERC-8257 araçları zincirde içe aktarılır (Demo 4) |
| **Z10** | Yayıncı kayıt olmazsa sistem aracı koruyamıyordu (benimsenme sorunu) | ✅ Kapatıldı: (a) ERC-8257'deki her araç tek işlemle, izin gerekmeden içe aktarılır, yayıncı zincirden okunur; (b) hiçbir registry'de olmayan araçlar **topluluk listesi** ile eklenir, kullanan şirket gözlediği sürümü sabitler, denetçiler onaylar. Sabitleyen kişi o sürümü denetleyemez ve davasında oy veremez |

---

## 4. Jüri cümlesi

> "Tarayıcılar *senin* şirketini korur, registry'ler *ne yayımlandığını* kaydeder. AgentShield ise bir şirketin doğruladığı tehdidi **teminatlı ve itiraz edilebilir bir süreçle** bağlı **tüm** şirketlere bir saniye içinde ulaştırır ve ajanları durdurmak yerine **doğrulanmış son güvenli sürüme geri döndürür**. Manifest aynı kalsa bile kod değişirse yakalar."

Rakiplerde bulunmayan dört somut özellik:

1. Kurumlar arası paylaşılan, hash'e (manifest **veya** paket) özel kill-switch. Yayıncının katılmasını beklemez: ERC-8257 araçları ve topluluk listesi.
2. Üç sonuçlu dava süreci (Upheld / Rejected / Fraudulent) ve sahte kanıtın hash ile objektif tespiti.
3. Engellemek yerine doğrulanmış güvenli sürüme otomatik geri dönüş.
4. Kod düzeyindeki saldırıda (postmark tipi) yalnızca zararlı artifact'ın iptal edilmesi, aynı manifesti taşıyan temiz sürümün kullanılmaya devam etmesi.
5. Denetçiler için para kazandıran ve yanlış oyu cezalandıran teşvik modeli; itirazlar değiştirilebilir bir ERC-792 hakemine gider (konsey yalnızca zaman kilitli varsayılan).

---

## 5. Açık kalan iyileştirmeler (öncelik sırasıyla)

| # | İyileştirme | Kapattığı zayıflık |
|---|---|---|
| 1 | **Gerçek Kleros veya UMA adaptörü** (arayüz hazır, Monad'da henüz yok) | Z5 |
| 2 | **Proxy entegrasyon testleri** (kasa invariant ve fuzz testleri yapıldı) | Z8 |
| 3 | **IPFS'e kanıt sabitleme** (bugün HTTP + içerik adresli) | Z3 |
| 4 | **npm `integrity` / OCI digest doğrudan desteği** (bugün yerel dosya SHA-256) | Z1 |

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

## 7. İkinci tur: jürinin soracağı dört zayıf nokta (5 Aralık 2026)

| Jüri sorusu | Değişiklik | Nerede | Kanıt |
|---|---|---|---|
| "Yayıncılar neden kayıt olsun?" | **Yayıncı gerekmez.** `importErc8257Tool` ERC-8257'deki bir aracı izin gerekmeden içe aktarır (yayıncı = ERC-8257 creator, zincirden okunur). `syncErc8257` güncellemeyi yeni bir *Pending* sürüm olarak çeker: denetlenmeden ve bekleme süresi dolmadan güvenilmez. `listCommunityTool` hiçbir registry'de olmayan araçlar için | `ToolRegistry`, `MockERC8257Registry` | **Demo 4**, `test_Erc8257ToolImportedAndUpdatesNeedAudit`, `test_CommunityListedToolProtectedWithoutPublisher` |
| "ERC-8257 hash'leri uyumlu mu?" | `hashScheme: "erc8257"` = keccak256(JCS). RFC 8785 anahtar sırası ve sayı biçimi test edildi; kanıt paketleri şemayı taşır | `shield/manifest.ts`, `shield/evidence.ts` | TS testi |
| "Konsey merkezi değil mi?" | İtirazlar **ERC-792 hakem arayüzüne** gider, Kleros'a takılabilir. Varsayılan `CouncilArbitrator` kararları **açık zaman kilidiyle** uygular (kuyruk → bekleme → herkes uygulayabilir), üye bu sürede onayını geri çekebilir. Konseyin doğrudan karar fonksiyonu kaldırıldı | `CouncilArbitrator`, `ThreatCaseManager.rule` | Demo 2, `test_CouncilRulingCanBeWithdrawnDuringTimelock`, `test_OnlyArbitratorCanRule` |
| "Denetçi neden dürüst oy versin?" | Her oy **oy teminatı** kilitler. Nihai kararla tutarlı olan teminatını geri alır ve havuzdan ödül alır; itirazda hakemin bozduğu oyun teminatı havuza gider. İtirazsız davada azınlık sadece teminatını geri alır (sürü davranışına karşı). Uzlaşma olmadan zaman aşımıyla kapanan davada kimse ceza almaz | `ThreatCaseManager._settleVoters` | `test_CoherentVotersRewardedUndisputedMinorityRefunded`, `test_AutoQuarantineLiftedWhenAppealWins` |
| "Konseyi kim değiştirir?" | Üye değişikliği 2/3 onay + **2 gün açık bekleme**. Bir değişiklik uygulanınca bekleyen diğer bütün teklifler geçersiz olur | `SecurityCouncil` | `test_CouncilRotationNeedsThresholdAndPublicDelay`, `test_CouncilRotationRejectsOutsidersAndStaleProposals` |
| "Kasadaki paranın güvende olduğunu nasıl biliyorsunuz?" | **Invariant testi:** rastgele yatırma, kilitleme, serbest bırakma, ceza, ödül ve çekim dizilerinde kasa bakiyesi her zaman kayıtlı bakiyelerin toplamına eşit. **Fuzz:** ceza kilitli tutarı, ödül havuzu aşamaz | `contracts/test/VaultInvariant.t.sol` | `invariant_vaultIsExactlySolvent`, 2 fuzz testi (256'şar deneme) |

Test durumu: 35 Solidity testi (3'ü invariant/fuzz) ve 8 TypeScript testi geçiyor. Demo 1, 2, 3 ve 4 yerel zincirde uçtan uca geçti.

**Bilerek yapılmayanlar:** Teminat ağırlıklı oy yok, çünkü akreditasyon varken ağırlık zengin denetçiye güç verir. Bir kişi bir oy, artı her oyda risk. Gerçek Kleros Monad testnet'te olmadığı için arayüz hazır ama varsayılan hakem zaman kilitli konsey.

---

## 8. Üçüncü tur: akreditasyon konseyden alındı (5 Aralık 2026)

Jürinin "konsey hâlâ kapıyı tutuyor, bu merkezi değil mi?" sorusuna cevap. Yeni denetçi kabulü artık **denetçilerin kendi işi** ve parası riske atılarak yapılıyor:

| Adım | Ne oluyor | Kontrat |
|---|---|---|
| 1 | Aday stake yatırır (`joinAuditors`). Bu tek başına denetçi yapmaz | `StakeVault` |
| 2 | Akredite **2 denetçi** kefil olur, her biri kendi taban stake'i kadar teminat kilitler | `sponsorAuditor` |
| 3 | **2 günlük açık bekleme**: herkes zincirde görür, konsey 2/3 ile veto edebilir | `PeerAccreditationQueued` olayı |
| 4 | Süre dolunca **herkes** kesinleştirir | `finalizePeerAccreditation` |
| 5 | Kefil teminatı **30 gün** kilitli kalır. Bu sürede kefil olunan denetçi ceza alırsa kefillerin teminatı ödül havuzuna gider | `releaseSponsorship`, `slashCount` |

**Neden zincir şart:** Kefaletin değeri, teminatın tarafsız bir yerde kilitli olması ve cezanın kimsenin onayına bağlı olmadan otomatik kesilmesi. Merkezi bir sunucuda "kefil oldum" sadece bir satır olurdu.

**Sybil maliyeti:** Kukla bir denetçi sokmak için iki gerçek denetçinin 30 gün boyunca para kilitlemesi ve 2 günlük açık bekleme süresinden veto yemeden geçmek gerekiyor. Kukla ceza alırsa kefiller de kaybediyor.

**Konseyin kalan rolü:** ilk denetçileri başlatmak, kabulü veto etmek veya akreditasyonu geri almak, acil karantina. Bunların hepsi 2/3 eşikli, üyelik değişimi de 2 gün zaman kilitli.

Testler: `test_PeerSponsorsAccreditAfterPublicDelay`, `test_CouncilVetoCancelsPendingPeerAccreditation`, `test_SponsorsLoseBondWhenSponsoredAuditorIsSlashed`, `test_SponsorBondReturnedAfterCleanLockPeriod`, `test_WithdrawnSponsorshipCancelsPendingAccreditation`, `test_OnlyAccreditedAuditorsSponsorAndNoSelfSponsor`.

Test durumu: **41 Solidity testi** (3'ü invariant/fuzz) ve 8 TypeScript testi geçiyor. Kefalet akışı Monad testnet'te de çalıştırıldı (`npm run testnet:peer`): yeni aday stake etti, iki denetçi kefil oldu, akreditasyon konsey dokunmadan 2 günlük bekleme kuyruğuna girdi. Demo 1-4 aynı deploy üzerinde zincirde geçti.

### Rakip taraması (tekrar, 5 Aralık 2026)

Aynı işi yapan bir proje bulunamadı:

- **"Kill switch" ürünleri** (Speakeasy, Aembit): tek şirketin gateway'inde bir kullanıcının veya oturumun erişimini keser. Aracın zararlı sürümünü kurumlar arası iptal etmez, zincir yok.
- **Attested Tool-Server Admission** (arXiv 2605.24248, `mcp-attested`): sunucunun imzalı izin belgesini tek kurumun sabitlediği güven köküne göre doğrular. Zincir dışı, tek kurum, iptal ileriki iş olarak bırakılmış.
- **AEGIS (Base):** denetçi kaydı, stake ve itiraz açma var. Ceza kuralı, iptal ve kurumlar arası kill-switch hâlâ tarif edilmiyor.

AgentShield'e özgü olanlar: kurumlar arası iptal, bir şirketin tespitinin bir saniye içinde diğerlerini koruması, objektif ceza kuralı, otomatik güvenli geri dönüş ve denetçilerin parasıyla kefil olduğu kabul süreci.

---

## 9. Neden blokzincir? ("Bunu bir veritabanı yapamaz mı?")

| Proje neye ihtiyaç duyuyor | Merkezi sunucuyla | Zincirde (AgentShield) |
|---|---|---|
| **Rakip şirketlerin ortak bir iptal listesine güvenmesi** | Listeyi tutan şirket bir tarafı kayırabilir, gizlice iptal kaldırabilir, hacklenebilir | Kimse sahibi değil. Kurallar kontratta, herkes aynı durumu okur |
| **Teminat, ceza, ödül** (ihbarcı, denetçi, itiraz eden) | Paraları bir şirket emanet tutar, cezayı o keser: güven ve hukuk sorunu | Para kontratta kilitli, ceza ve ödül kurala göre otomatik |
| **Kimin neye karar verdiğinin kanıtı** | Loglar silinebilir, değiştirilebilir | Her oy, karantina, iptal ve itiraz kalıcı ve herkese açık |
| **Sansüre direnç** | Yayıncı tehdit eder veya para verirse iptal sessizce kalkabilir | Kaldırmak için dava süreci gerekiyor. Hakem kararı bile açık zaman kilidinden geçiyor |
| **Okuyan için izin gerekmemesi** | API anahtarı, hesap, kesinti | Proxy herhangi bir RPC'den okur, birden fazla RPC ile çapraz kontrol eder, zincire hiçbir şey yazmaz (gizlilik) |
| **Başka standartlarla birleşmek** | Entegrasyon anlaşması gerekir | ERC-8257 kayıtları izin gerekmeden içe aktarılır, ERC-792 hakemleri (Kleros) takılabilir |
| **Hız** | Hızlı | Monad'ın hızlı kesinliği sayesinde diğer şirketler testnet'te karantinadan 1-5 sn sonra korundu (genel RPC ve 2 sn'lik yoklama ile; yerel düğümde 200-400 ms). Düşük gas küçük teminatları mümkün kılıyor |

**"Zinciri çıkar" testi:** Zincir kaldırılırsa sistem yavaşlamaz, **çalışmaz hâle gelir**. İhbarcı, denetçi, kefil ve itiraz edenin teminatlarını birinin emanet tutması ve kimin kaybettiğine onun karar vermesi gerekir. Bu da tam olarak çözmeye çalıştığımız güven sorunudur. Şeffaflık kaydı (Sigstore/Rekor) neyin yayımlandığını kanıtlar ama doğru olup olmadığına karar veremez, teminat tutamaz, itiraz yürütemez. Konsorsiyum veritabanı ise her yeni üye için hukuki anlaşma ve bir işletmeci ister. Burada yeni şirket sadece bir RPC'ye bağlanır, yeni denetçi zincirde kefaletle girer.

**Dürüst sınır:** Sadece "tehdit listesini paylaşmak" merkezi bir servisle de yapılabilir (Socket bunu yapıyor). Zincir olmadan yapılamayan şey, **birbirine güvenmeyen rakiplerin, para riske atılarak işleyen ve kimsenin sahibi olmadığı bir karar sürecini** paylaşmasıdır. AgentShield'in değeri bu süreçte. Konsey hâlâ güvenilen bir küme, ama yetkisi süreli karantina ile sınırlı ve itiraz kararları zaman kilitli, açık ve değiştirilebilir bir hakeme bağlı.

---

## Kaynaklar

- ERC-8257: https://eips.ethereum.org/EIPS/eip-8257 · https://docs.opensea.io/docs/agent-tool-registry
- AEGIS (Base): https://dev.to/aegiszk_d7b6abafecde0bb42/we-scanned-2640-mcp-tools-heres-why-ai-agents-need-a-trust-layer-2fei · https://github.com/aegis-zk
- proof-of-agent: https://github.com/proof-of-agent/protocol
- Trustworthy MCP Registry (Sigstore/Rekor): https://www.mdpi.com/1999-5903/18/5/243
- MCPThreatHive: https://arxiv.org/pdf/2604.13849 · MCP-38 taksonomisi: https://arxiv.org/pdf/2603.18063
- Attested Tool-Server Admission: https://arxiv.org/abs/2605.24248
- Kill switch örnekleri: https://www.speakeasy.com/blog/release-kill-switches · https://aembit.io/blog/introducing-the-ai-agent-kill-switch-instant-single-user-revocation/
- Shai-Hulud ve MCP Registry: https://www.ox.security/blog/shai-hulud-outbreak-debrief-the-worm-evolves-into-mcp/
- postmark-mcp ve rug pull: https://buglens.app/blog/mcp-server-security-tool-poisoning-rug-pulls-2026/
- NSA MCP rehberi: https://www.nsa.gov/Portals/75/documents/Cybersecurity/CSI_MCP_SECURITY.pdf
- Kurumsal registry ve gateway karşılaştırması: https://dev.to/kuldeep_paul/top-5-mcp-registry-tools-for-enterprise-ai-governance-2026-52ap
- Socket MCP: https://socket.dev/blog/socket-mcp-supply-chain-investigation

Not: Rakiplere ait bazı rakamlar (indirme sayıları, CVE numaraları, staking iddiaları) ikincil kaynaklardan geliyor ve bağımsız olarak doğrulanmadı.
