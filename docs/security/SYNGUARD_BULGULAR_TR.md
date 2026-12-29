# SynGuard-SDN | Güvenlik ve güvenilirlik raporu

22 Aralık 2026 | main / 1e8766e + ilk aşamanın yerel değişiklikleri

## Yönetici özeti

SynGuard, izole bir IPv4 laboratuvarında ölçümden engellemeye kadar tüm süreci gösterebiliyor. Gerçek ağda ilk pilotu yalnızca izleme modunda yürütmeyi öneriyorum. Otomatik engelleme için en önemli koşul, operatörün hangi trafiğe müdahale edildiğini ve işlemin sonucunu güvenilir biçimde görebilmesi.

### Öncelikli kararlar

| Öncelik | Kanıt | Önerilen karar |
| --- | --- | --- |
| Önce kayıt | Yazma hatasında HTTP 200 döndü. Arşivde sıfır kayıt vardı. | Başarı yanıtını kalıcı kayda bağla. |
| Sonra teyit | Aynı olay terminalde DROP, grafikte ALLOW göründü. | Model, politika ve anahtar sonuçlarını ayır. |
| Ölçümü koru | Eksik yanıttan 60 saniye sonra da yeni istek yoktu. | Eksik ölçümü iptal et ve otomatik yeniden başlat. |

### İlk aşama neyi değiştirdi?

OpenFlow varsayılan olarak yalnızca yerel arayüzde çalışıyor. Uzak bağlantılar karşılıklı TLS gerektiriyor. Tahmin servisi denetleyiciyi doğruluyor. Eski hesaplar için yerel kurtarma yolu eklendi. Gerçek kurulumdaki sırların yenilenmesi ve hesap sahiplerinin doğrulanması ayrıca gerekiyor.

### İncelemenin sınırı

72 backend ve 42 Python testi geçti. Ek hata senaryoları, mevcut testlerin kapsamadığı üç önemli davranışı doğruladı. Docker Linux motoru çalışmadığı için Mininet ve gerçek anahtarlarla uçtan uca doğrulama yapılmadı. Sonuçlar bir sızma testi veya üretim onayı sayılmaz.

## Kontrol kanalı ve hesap güvenliği

İlk aşamada kodla giderilen riskleri canlı kurulumda yapılacak işlemlerden ayırmak gerekiyor. Buradaki sonuçlar çalışma kopyasındaki değişikliklere aittir.

### G01 | OpenFlow birden fazla arayüzde dinliyordu

**Kodda giderildi · Yerel doğrulama**

OS-Ken 5.0.0 başlangıç ayarları değişiklikten önce tüm IPv4 arayüzlerinde 6633 ve 6653 portlarını seçiyordu. Compose'un yerel port ayarı ana makinedeki denetleyiciyi kapsamıyordu. Dış ağdan erişim durumu ölçülmedi.

**Sonuç** · Varsayılan hedef artık yalnızca 127.0.0.1:6653. Yerel TLS testinde geçerli istemci sertifikası kabul edildi, sertifikasız bağlantı reddedildi. Uzak kullanımda yönetim arayüzünü ve anahtarlara ayrılmış sertifika otoritesini ayrıca doğrulayın. Sertifika ile anahtar kimliği bire bir eşlenmiyor.

> sdn_controller.py, 17-44 ve 85-88 | tests/test_control_channel.py

### G02 | Tahmin servisi çağıranı doğrulamıyordu

**Kodda giderildi · HTTP testi**

Önceden tahmin servisine erişebilen bir süreç, panelin geçerli saydığı bildirimlerin üretilmesine yol açabiliyordu. Yeni ortak doğrulama katmanı, istek gövdesi işlenmeden önce ayrı bir denetleyici anahtarı istiyor.

**Sonuç** · XGBoost ile yerel HTTP testinde anahtarsız istek 401, denetleyicinin isteği 200 aldı. Yalnızca geçerli istek bir test bildirimi üretti. LSTM aynı doğrulamayı kullanıyor. LSTM modelinin çalışması bu turda sınanmadı.

> control_channel.py | api_server_xgboost.py | api_server_lstm.py | docker-compose.yml

### G03 | Eski hesaplar ve geçmişte yayımlanan bilgiler

**Kurulumda doğrulanmalı · Yüksek öncelik**

Git geçmişinde eski veritabanı dosyası bulunuyor. Önceki inceleme iki hesabın parola özetinin yayımlandığını bildiriyor. Bu hesapların güncel parolaları bilinmiyor. Çalışma kopyasında gerçek .env veya kalıcı veritabanı yoktu.

**Gereken işlem** · token_version sütunu bulunmayan veritabanlarında tüm mevcut hesaplar kilitlenir. Daha önce yükseltilmiş veritabanlarında bilinen varsayılan parolayı kullanan yöneticiler kilitlenir. Sahipliği doğrulanmış hesapları yerel terminalden kurtarın. İfşa edilmiş sırları ve yeniden kullanılan parolaları her ortamda yenileyin.

> backend/server.js, 91-115 ve 219 | backend/recovery.js | docs/security/SECURITY_REVIEW.md

## Olay kayıtları ve ağdaki gerçek durum

Aşağıdaki üç bulgu ilk aşama sonrasında yeniden üretildi. İlk ikisinde geçici SQLite ve yerel Socket.IO istemcisi, üçüncüsünde sahte anahtar ve kontrollü saat kullanıldı.

### O01 | Kaybolan olay için başarı yanıtı

**Açık · Yüksek öncelik · Yerel test**

SQLite yazma kilidi sırasında sunucu HTTP 200 döndürdü ve kritik alarm yayımladı. Günlükte yazma hatası vardı. Kilit kalkınca olay sayısı sıfırdı. Sağlıklı bir sonraki işlemde sayı bire çıktı. Canlı alarmı gören operatör daha sonra aynı olayı arşivde bulamayabilir.

**Düzeltme** · Her olaya benzersiz kimlik verin. Kaydetme sonucu kesinleşmeden kayıt başarısı bildirmeyin. Ön alarmı beklemede gösterin. Başarısız teslimatı sınırlı biçimde yeniden deneyin.

**Kabul ölçütü** · Kilitliyken yanlış başarı mesajı üretilmemeli. Aynı kimlikle tekrarlanan bildirim arşivde tek kayıt oluşturmalı.

> backend/server.js, 293-315 | IncidentTable.jsx, 8-19 | api_server_xgboost.py, 51-64

### O02 | Panel ve engelleme kararı çelişiyor

**Açık · Yüksek öncelik · Yerel test ve kod**

Sabit IP istisnasına giren %94 skorlu DROP örneği terminalde DROP, grafik verisinde ALLOW ve %2 göründü. Arşive kayıt eklenmedi. Denetleyici bu istisnayı uygulamıyor. Ayrıca anahtara komut gönderildikten sonra kurulum doğrulanmıyor. Bazı MAC temelli önlemler yalnızca terminale yazılıyor.

**Düzeltme** · Ham skoru, politika gerekçesini, alarm bastırma kararını, komutu ve anahtar yanıtını ayrı saklayın. Kuralın tabloya girdiğini sorgulayın. Düşürülen paket sayısını ayrıca izleyin.

**Kabul ölçütü** · Teyit yoksa işlem beklemede görünmeli. Bastırılan alarmın ham verisi ve gerekçesi arşivde bulunmalı.

> backend/server.js, 253-306 | sdn_controller.py, 294, 329-345 ve 454-475

### O03 | Parçalı yanıt eksik kalınca izleme duruyor

**Açık · Yüksek öncelik · Sahte anahtar testi**

Son parça gelmediğinde anahtar değerlendirme durumunda kalıyor. Testte 60 saniye sonra toplam istek sayısı hâlâ birdi. Yeniden bağlanıp tek güncel akış bildirildiğinde bellekte iki akış kaldı. Bu durum ölçüm kaybına ve eski sayaçların kullanılmasına yol açabilir.

**Düzeltme** · Eksik yanıt ile yavaş değerlendirmeyi ayırın. Parçaları bağlantı ve işlem kimliğiyle eşleştirin. Süre dolduğunda yarım yanıtı silip yeni ölçüm isteyin.

**Kabul ölçütü** · Eksik ölçüm otomatik toparlanmalı. Yeniden bağlantıda önceki bağlantıdan sayaç kalmamalı.

> sdn_controller.py, 138-154, 307-315 ve 351-379 | tests/test_controller.py

## Modelin güvenilirliği

Kayıtlı XGBoost modelindeki 150 artırma turu incelendi. Tablodaki paylar, ağaçların eğitim sırasında bir özelliği kullandıkları bölünmelerden elde ettiği toplam kazancı gösterir.

| Model girdisi | Bölünme sayısı | Kazanç payı |
| --- | ---: | ---: |
| Ortalama paketler arası süre | 706 | %66,28 |
| Paket hızı | 730 | %24,25 |
| Bayt hızı | 72 | %6,70 |
| Ortalama paket boyutu | 27 | %2,76 |

### M01 | Dört alan iki bağımsız ölçüye dayanıyor

**Açık · Yüksek öncelik · Model ve kod incelemesi**

Kazancın %90,53'ü ilk iki alana ait. Canlı sistemde süre değeri paket hızının tersi, bayt hızı ise paket hızıyla ortalama boyutun çarpımı. Küçük ortalama boyutlarda iki alan daha sıfırlanıyor. Bu hesaplama paketlerin zaman içindeki düzensizliğini göstermiyor. Kazanç payı canlı başarı oranını ölçmez.

**Düzeltme** · Eğitim ve canlı özellik üretimini aynı örneklerle karşılaştırın. Hedef servis, kaynak çeşitliliği, trafik yönü ve bağlantı tamamlama oranının katkısını ayrı ölçün.

> sdn_controller.py, 396-436 | api_server_xgboost.py, 75-85 | xgboost_model.json

### M02 | Bildirilen başarı bağımsız veride doğrulanamıyor

**Açık · Yüksek öncelik · Belge ve test incelemesi**

README'de %99,6 doğruluk bildiriliyor. Eğitim betiği, veri sürümü ve ayrılan oturum listeleri depoda yok. Eğitim ve değerlendirme verilerinin kesişip kesişmediği bilinmiyor. Dört olumlu test örneğinin üçünde son kararı yüksek hız kuralı belirliyor.

**Kabul ölçütü** · Aynı deneyin tüm ölçümlerini aynı grupta tutun. Yalnız kuralları, yalnız modeli ve birleşik sistemi görülmemiş oturumlarda karşılaştırın. Yanlış engel/saat ve hizmet erişilebilirliğini yayımlayın.

> README.md, 39-61 | tests/test_ai_service.py, 38-48 | api_server_xgboost.py, 89-115

### M03 | LSTM geçmişi yeni oturuma taşınabilir

**Açık · Orta öncelik · Alternatif model**

İlk ölçüm 10 kez çoğaltılıyor. Akış sayısına sınır var, ancak uzun sessizlik sonrası geçmiş silinmiyor. Yerel ölçekleyici de pickle ile yükleniyor. Bu yol varsayılan XGBoost imajında çalışmıyor.

**Düzeltme** · Akış geçmişine süre sınırı ekleyin. Yeniden bağlantıyı test edin ve ölçekleyiciyi güvenilir bir kaynaktan doğrulayın.

> api_server_lstm.py, 23-29, 45-50 ve 114-146

## Operatör ekranı ve oturumlar

Panelin verdiği bilgi, bağlantı kopukluğunu ve eksik ölçümü normal trafikten ayırmalı. Bir alarmın ekranda ne kadar kaldığı ile ağ kuralının ömrü ayrı izlenmeli.

### P01 | Veri yokken sistem sağlıklı görünebiliyor

**Açık · Yüksek öncelik · Yerel test ve kod**

Çevrimiçi etiketi sabit. Alarm yokken gösterge %2 ve NORMAL gösteriyor. Son alarmdan sonra 10,3 saniye veri gönderilmediğinde bağlı istemciye kapanış bildirimi ulaşmadı. Bu bildirim ancak yeterli süre geçtikten sonra yeni normal veri gelirse üretiliyor.

**Düzeltme** · Son geçerli ölçümü, bağlantı durumunu ve aktif engelleri ayrı gösterin. Sessizlikte verinin eskidiğini belirtin. Yeniden bağlantıda güncel durumu sorgulayın.

> Dashboard.jsx, 33-62 ve 189-191 | AttackGaugeWidget.jsx, 1-3 | backend/server.js, 311-313

### P02 | Grafik ve açıklama yanlış yorumlanabiliyor

**Açık · Orta öncelik · Kod incelemesi**

Bir akışın farklı anahtarlardaki ölçümleri aynı seriye girebiliyor. Aktarımda hedef ve anahtar bilgileri kayboluyor. Terminal kaynak IP'yi hedef olarak adlandırıyor. Açıklama sabit metin, gösterilen süre ise yalnızca Python içindeki hazırlık ve karar süresini kapsıyor.

**Düzeltme** · Gözlem ve olay kimliklerini ayırın. Grafik kapsamını ve zaman penceresini yazın. Model süresini, kural gerekçesini ve doğrulanmış engelleme gecikmesini ayrı gösterin.

> api_server_xgboost.py, 51-64 ve 104-115 | backend/server.js, 280-306 | LiveTrafficMonitor.jsx

### P03 | Çıkış ve sorumluluk takibi eksik

**Açık · Orta öncelik · Kod incelemesi**

Çıkış yerel depolamayı temizliyor. Diğer sekmelerin açık bağlantıları hemen kapanmayabilir. JWT süresi sekiz saat. Ayrıca son bağlanan yönetici çevrimdışı olsa bile yeni olaylar kendisine atanabiliyor. Tarayıcıda bir XSS açığı doğrulanmadı.

**Düzeltme** · Sunucuda oturumu iptal edin, ilgili soketleri kapatın ve sekmeleri eşitleyin. Olayı üstlenen kullanıcıyı açık bir işlemle kaydedin.

> frontend/src/api.js, 4-25 | Dashboard.jsx, 70-73 | backend/auth.js, 40-44 | backend/server.js, 157-188

### P04 | Arşiv ve topoloji görünümü sınırlı

**Açık · Orta öncelik · Kod incelemesi**

Arşiv yalnızca son 100 olayı saat bilgisiyle gösteriyor. Okuma hataları boş liste gibi görünebilir. Terminal dizisi sınırsız büyüyor. Harita sabit yedi anahtar ve sekiz cihaz içeriyor.

**Düzeltme** · Tarihli sayfalama, hata durumu ve sınırlı terminal geçmişi ekleyin. Topolojiyi denetleyiciden alın veya örnek ağ olduğunu belirtin.

> IncidentTable.jsx, 8-46 | Dashboard.jsx, 60-62 | TopologyMap.jsx, 72-128

## Ağ kapsamı ve işletim riskleri

Bu bölümdeki etkiler kod ve yapılandırma incelemesine dayanıyor. Gerçek ağ kapasitesi, kurumsal yönlendirme yapısı ve uzun süreli yük altında ölçüm yapılmadı.

### A01 | Engelleme birden fazla hizmeti etkileyebilir

**Açık · Yüksek öncelik · Ağ tasarımı**

IPv4 kuralları protokol veya port bazında ayrılmıyor. Aynı adres çifti arasındaki başka hizmetler de etkilenebilir. IPv6 işleyicide bırakılıyor. Birden fazla IP kullanan yönlendiriciler için tek cihaz varsayımı yanlış engellemeye neden olabilir.

**Kabul ölçütü** · Desteklenen protokolleri belirtin. Uç cihaz ve yönlendirici portlarını ayırın. Bir hizmete uygulanan önlemin aynı cihazdaki diğer meşru hizmetleri etkilemediğini ölçün.

> sdn_controller.py, 64-75, 170-172, 204, 275-296 ve 329-345

### A02 | Yoğunluk altında kararlar gecikebilir

**Açık · Yüksek öncelik · Performans riski**

Denetleyici ölçümleri tek döngüde art arda HTTP istekleriyle değerlendiriyor. XGBoost servisi iki tahmin çağrısı yapıyor ve her bildirim için yeni bir iş parçacığı başlatıyor. Mevcut akış kontrolü yükü azaltıyor, ancak yoğunluk altında ölçüm aralığı uzayabilir.

**Düzeltme** · Sınırlı işçi sayısı ve küçük toplu tahminleri karşılaştırın. En eski ölçüm yaşını, teslim edilemeyen olayları ve uçtan uca gecikmenin 95. yüzdelik değerini izleyin.

> sdn_controller.py, 307-315 ve 360-474 | api_server_xgboost.py, 68-115

### A03 | Uzak erişim ve laboratuvar izolasyonu

**Açık · Ortama bağlı · Dağıtım**

Panel ve API yerel HTTP kullanıyor. Ağ üzerinden kullanım için HTTPS ve güvenli WebSocket yapılandırması gerekiyor. Mininet deney betiği geniş sistem yetkileri istiyor ve çıkarım servisiyle ağ alanını paylaşıyor.

**Düzeltme** · Uzak paneli TLS sonlandıran bir ters vekil arkasında tutun. Ayrı laboratuvar sanal makinesi ve yalnız deney için üretilmiş anahtarlar kullanın.

> .env.example | docker-compose.yml | docs/security/mininet/run.sh

### A04 | Otomatik kontroller bazı hataları kaçırıyor

**Açık · Orta öncelik · Derleme ve kod**

Ön yüz derlendi, ancak ESLint beş kullanılmayan değişken ve iki React effect hatası bildirdi. CI ön yüzde yalnızca derleme yapıyor. Alternatif Mininet başlatıcısı depoda olmayan iki dosyaya başvuruyor.

**Düzeltme** · CI'a lint, arayüz ve servisler arası tutarlılık testlerini ekleyin. Tek desteklenen başlatma yolunu temiz bir Linux kurulumunda doğrulayın.

> .github/workflows/ci-pipeline.yml | mininet_run.py, 35-37 | start.sh

## Doğrulama ve uygulama planı

İlk hedef, olayları tespitten kalıcı kayda kadar izleyebilmek. Bunun ardından yanlış engelleme ve gecikme ölçümlerinin saha koşullarında tekrarlanması gerekiyor.

### Test kapsamı

| Kontrol | Sonuç | Kapsam |
| --- | --- | --- |
| Backend | 72 / 72 geçti | Yerel HTTP, Socket.IO ve geçici SQLite |
| Python | 42 / 42 geçti | Sahte anahtarlar, gerçek XGBoost ve kanal testleri |
| Karşılıklı TLS | Geçti | Geçici sertifika ile yerel bağlantı testi |
| Arayüz | Derlendi | ESLint 7 hata bildirdi. Ana JS paketi 642 kB. |
| Docker Compose | Yapı geçerli | Konteynerler çalıştırılmadı. |

### Önerilen teslim sırası

**1. Kayıt ve teyit** · Önce O01, O02 ve O03 için otomatik regresyon testleri ekleyin. Kayıt hatası, geciken anahtar yanıtı ve yeniden bağlantı aynı test dizisinde yer alsın. P01 için bağlantı kaybı operatöre açıkça bildirilsin.

**2. Güvenli pilot** · G03 için hesap geçişini doğrulayın. M01, M02, A01 ve A02 ölçümlerini yalnızca izleme modunda toplayın. Kabul edilebilir yanlış engel oranını ve gecikme bütçesini hizmet sahipleriyle belirleyin.

**3. Kontrollü etkinleştirme** · Önce operatör onaylı müdahaleyi deneyin. Her engelin gerekçesi, anahtardaki durumu, kaldırılma zamanı ve kayıt kimliği izlenebildiğinde otomatik moda geçişi değerlendirin.

### Kanıtlar ve başvuru kaynakları

Depo yollarında backend ve frontend klasörleri synguard-dashboard altında yer alır. JSX adları frontend/src/components ve dashboard alt klasörüne aittir. Satır numaraları ilk aşama sonrasındaki yerel sürüme göre verilmiştir.

[OS-Ken OpenFlow 1.3 mesajları](https://docs.openstack.org/os-ken/latest/ofproto_v1_3_ref.html) | [Open vSwitch TLS yapılandırması](https://docs.openvswitch.org/en/latest/howto/ssl/) | [OWASP oturum yönetimi](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

[XGBoost özellik kazancı](https://xgboost.readthedocs.io/en/stable/python/python_api.html#xgboost.Booster.get_score) | [Oturum gruplarıyla değerlendirme](https://scikit-learn.org/stable/modules/cross_validation.html#group-k-fold) | [GitHub hassas veri rehberi](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)

Canlı sızma testi, bağımsız yeniden eğitim, yeni bağımlılık taraması ve uzak anahtar doğrulaması bu incelemenin kapsamı dışındadır. Depodaki önceki taramalar geçmiş sürümü belgeliyor.
