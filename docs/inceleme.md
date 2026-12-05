# AgentShield: Tasarım incelemesi ve farklılaşma (5 Aralık 2026)

## Zaten var olanlar
- **AEGIS Protocol (Base mainnet):** MCP araçları için onchain kayıt ve teminatlı denetçi attestation'ları. En yakın rakip. Slashing, iptal ve kuruluşlar arası kill-switch tarif edilmiyor.
- **ERC-8257** (onchain AI araç kaydı + manifest hash) ve **ERC-8004** (ajan kimlik, itibar ve doğrulama kayıtları). Rakip olarak değil, uyum katmanı olarak ele alınmalı.
- Hash pinleme ve rug-pull tespiti için mcp-pin, mcp-watchdog, Trail of Bits proxy'si, Snyk agent-scan ve Docker MCP Catalog (commit pinleme) var. Resmi MCP Registry yalnızca namespace sahipliğini doğruluyor.
- 2026 sektör raporlarında belirtilen boşluk şu: zararlı bir sürümün kuruluşlar arasında paylaşılması ve geri çekilmesi için bir mekanizma yok.

## Orijinal dokümandaki eksikler ve MVP'deki çözümleri
| Eksik | MVP'deki çözüm |
|---|---|
| "Sürüm 1.1" sunucunun kendi beyanı | Sürüm kimliği = kanonik manifestin SHA-256'sı |
| Karantina, rakibe karşı ucuz bir saldırı aracı olabilir | Karantina için açık ve teminatlı bir dava gerekir. Süresi sınırlıdır, en fazla 2 uzatma yapılabilir ve sadece tek bir hash'i etkiler |
| Onaylayan denetçi aynı davada oy verebilir | Kontratta çıkar çatışması kuralı: ihbarcı, yayıncı ve onaylayanlar oy veremez |
| Her bloklama işi durdurur | Otomatik geri dönüş: son onaylı sürümün pinlenmiş endpoint'i hash ile doğrulanır |
| "Reddedildi" ile "sahte" ayrımı belirsiz | Üç sonuç var: Upheld, Rejected (ceza yok) ve Fraudulent (teminat yayıncıya gider) |
| Denetçi cezası öznel | Objektif kural: zararlı yük onaylanan manifest baytlarının içindeyse onay teminatı kesilir |
| Zincire erişilemezse ne olacağı belirsiz | Tazelik sınırı aşılınca fail-closed (varsayılan 15 sn) |

## Farklılaştırıcılar (demoda gösteriliyor)
1. Otomatik güvenli geri dönüş (B ve C ajanları çalışmaya devam ediyor).
2. Objektif slashing (dikkatsiz denetçinin onay teminatı kesiliyor).
3. Kendi kendini doğrulayan kanıt paketi (sahte kanıt, hash'i yeniden hesaplayarak yakalanıyor).
4. Ölçülen koruma süresi (yerelde yaklaşık 200-400 ms) ve proxy'lerin zincire hiç yazmaması (gizlilik).

## Jüriye dürüstçe söylenmesi gerekenler
- Manifest hash'i, uzak sunucunun arka planda ne çalıştırdığını kanıtlamaz. stdio paketlerinde `packageHash` artık proxy tarafından kontrol ediliyor (Demo 3), ama uzak HTTP sunucularda arka uç kodu hâlâ doğrulanamıyor.
- Konsey 2/3 imzayla çalışıyor. Yetkisi artık sınırlı: denetçi kabulü denetçilerin kefaletiyle yapılıyor (konsey sadece veto eder), itirazlar zaman kilitli ERC-792 hakemine gidiyor, üyelik değişimi 2 gün bekliyor. Gerçek Kleros/UMA adaptörü Monad'da henüz yok.
