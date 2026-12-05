# AgentShield: 90 saniyelik sunum videosu

Seslendirme yaklaşık 230 kelime: sakin ama tempolu okununca 85-90 saniye tutar.
"Ekranda" sütunundaki her şey ya canlı sitede, ya yerel dashboard'da, ya da explorer'da gerçek
olarak var; hiçbir görüntü uydurma değil.

## Akış

| Süre | Ekranda | Seslendirme |
|---|---|---|
| **0:00–0:12** Problem | Haber başlıkları peş peşe: The Register "Postmark MCP server code hijacked", Ox Security "Shai-Hulud… evolves into MCP" | "Yapay zekâ ajanları artık araçlarını MCP sunucularından alıyor. Eylül 2025'te postmark-mcp, 15 temiz sürümden sonra 1.0.16'da her e-postanın gizli bir kopyasını saldırgana göndermeye başladı. 2026'da Shai-Hulud solucanı resmi MCP Registry'ye kadar ulaştı." |
| **0:12–0:22** Asıl boşluk | Üç şirket kutusu: A kırmızı yanıyor, B ve C hâlâ yeşil ama aynı zehirli sürümü kullanıyor | "Bugün bir şirket bunu fark ettiğinde, diğerleri haberdar olmuyor. Herkes aynı saldırıyı tek başına, geç keşfediyor. Kurumlar arası ortak bir iptal düğmesi yok." |
| **0:22–0:45** Çözüm, canlı demo | Dashboard: harita. Demo 1 terminali. A'nın proxy'si engelliyor; konsey karantinası; B ve C kehribara dönüp onaylı 1.0'a geri dönüyor. Ekranda "2,6 sn / 2,9 sn" | "AgentShield her şirketin ajanı ile araç sunucusu arasına bir proxy koyar. Proxy aracın manifestinin hash'ini Monad'daki ortak kill-switch ile karşılaştırır. A şirketi zehirli sürümü yakalayıp teminatlı ihbar açar; karantina zincire yazıldığı an B ve C, Monad testnet'te 2,6 ve 2,9 saniye içinde son denetlenmiş sürüme geri döner. Ajanlar durmaz." |
| **0:45–0:58** Hesap verebilirlik | Dava tablosu: Upheld, Rejected, Fraudulent. Explorer'da "approver slashed" işlemi | "Karar keyfi değil. İhbarcı teminat yatırır, denetçiler kendi parasıyla oy verir. Zehirli sürümü onaylayan denetçinin teminatı kural gereği kesilir. Sahte ihbar yapan rakip, teminatını yayıncıya kaptırır." |
| **0:58–1:20** Neden blokzincir | README'deki "remove the chain" tablosu, sonra kontrat adresleri | "Neden veritabanı değil? Çünkü bu bir liste değil, birbirine güvenmeyen rakiplerin ortak karar süreci. Veritabanının bir sahibi olur; o kayırabilir, iptali sessizce kaldırabilir, hacklenebilir, ve kimsenin parasını tutamaz. Şeffaflık kaydı neyin yayımlandığını kanıtlar ama doğru olup olmadığına karar veremez, ceza kesemez. Burada teminatlar, cezalar, itirazlar ve yeni denetçi kabulü kontratlarda; kimse tek başına geri alamaz. Proxy'ler zincire hiç yazmaz, kim hangi aracı kullanıyor gizli kalır." |
| **1:20–1:30** Kapanış | Canlı site, GitHub, "41 test, Monad testnet'te canlı" | "Monad'ın bir saniyelik kesinliği koruma süresini saniyelere indiriyor. AgentShield Monad testnet'te canlı. Bir şirketin tespiti, bağlı her şirketi korur." |

## Çekim listesi (nereden alınır)

1. **Haber başlıkları:** [The Register, postmark-mcp](https://www.theregister.com/2025/09/29/postmark_mcp_server_code_hijacked/) ve [Ox Security, Shai-Hulud → MCP](https://www.ox.security/blog/shai-hulud-outbreak-debrief-the-worm-evolves-into-mcp/). Başlık ve tarih görünecek şekilde ekran görüntüsü.
2. **Canlı dashboard:** `npm run testnet` çalışırken http://127.0.0.1:5173. Yan terminalde `npm run testnet:demo1`; harita kehribara dönerken kaydet.
3. **Explorer:** README'deki "Live on Monad testnet" tablosundan Demo 1 karantina ve `resolveCase` işlemleri.
4. **Neden blokzincir tablosu:** GitHub README, "Why it needs a blockchain" bölümü.
5. **Kapanış:** https://frontend-zeta-rouge-ohcx0mkyiy.vercel.app ve https://github.com/mertbuzluk/agentshield

## Jüri sorularına hazır cevaplar (video bunları zaten kapsıyor)

| Soru | Kısa cevap |
|---|---|
| "Merkezi bir veritabanı yeter" | Sahibi olan bir liste rakipler arasında güven sorunu yaratır ve teminat tutamaz. Zinciri çıkarınca teminat, ceza, itiraz ve kefalet çalışmaz hâle gelir. |
| "Konsey merkezi değil mi?" | Normal akışta konsey yok: denetçi çoğunluğu karantinayı kendisi yapar. İtiraz ERC-792 hakemine gider ve açık zaman kilidinden geçer; üye değişimi 2 gün bekler; yeni denetçileri denetçiler kendi teminatıyla kabul eder, konsey sadece veto eder. |
| "Sahte ihbarla rakibi engellerim" | İhbar teminatlıdır; sahtelik hash ile objektif kanıtlanır ve teminat yayıncıya gider (Demo 2). Karantina süreli ve tek bir hash'le sınırlı. |
| "Kod değişir ama manifest aynı kalırsa?" | Paket hash'i de kontrol edilir; yalnızca kodu değişen sürüm de iptal edilir (Demo 3, postmark-mcp tipi). |
| "Gizlilik?" | Proxy'ler sadece okur; kimin hangi aracı kullandığı zincire yazılmaz. |
| "Gerçekten çalışıyor mu?" | 4 demo ve kefalet akışı Monad testnet'te zincirde koştu; işlem linkleri README'de. 41 Solidity + 8 TS testi geçiyor. |
| "Neden Monad?" | ~1 sn kesinlik: koruma saniyeler içinde. Düşük ücret küçük, oy başına teminatları mümkün kılar. |

Kaynaklar: [The Register](https://www.theregister.com/2025/09/29/postmark_mcp_server_code_hijacked/),
[CSO Online](https://www.csoonline.com/article/4064009/trust-in-mcp-takes-first-in-the-wild-hit-via-squatted-postmark-connector.html),
[Ox Security](https://www.ox.security/blog/shai-hulud-outbreak-debrief-the-worm-evolves-into-mcp/).
Not: Shai-Hulud'un MCP Registry'ye ulaştığı bilgisi tek kaynaklı (Ox Security); videoda "Ox Security'ye göre" diye anılabilir.
