# 01 · Mevcut modellerin ve ilk eğitimin analizi

Etiketler: **[Kod]** proje kodundan doğrulandı · **[Ölçüm]** bu aşamada ölçüldü · **[Kaynak]** akademik kaynak, [KAYNAKLAR.md](KAYNAKLAR.md) · **[Tahmin]** teknik tahmin · **[Varsayım]** henüz doğrulanmadı

Bu aşamada hiçbir model eğitilmedi. Betikler [analysis/](analysis/), çıktıları [analysis/results/](analysis/results/) klasöründe.

## Kısa sonuç

1. **Mevcut XGBoost modeli yetersiz.** Canlı sistemde tek bir kuraldan ibaret: "paketler 128 bayttan küçük ve saniyede 16.529'dan fazla". Bu artık 400.000 örneğe değil, bütün olasılıkların taranmasına dayanıyor. **[Ölçüm]**
2. **Kök neden veri.** Eğitimdeki bütün saldırılar tek bilgisayardan, tek hedefe, altı dakikalık tek kayıttan geliyor. Modelin öğrendiği "hız", saldırının değil o laboratuvarda bir yanıtın ne kadar çabuk geldiğinin ölçüsü. **[Ölçüm]**
3. **Yayımlanan %99,6 doğruluk geçerli bir başarı ölçüsü değil.** Değerlendirilen satırların %85'i eğitimde kullanılmıştı. **[Ölçüm]**
4. **LSTM'in anlamlı bir işlevi yok.** Zaman serisi sandığı şey, art arda gelen farklı akışlar. Canlıda XGBoost'tan daha geç ve daha dar bir aralıkta alarm veriyor. **[Ölçüm]**
5. **Model kapatılsa sistem hiçbir algılama yeteneğini kaybetmez.** Denetleyici aynı eşiği kendisi uyguluyor. **[Kod]**

## 1. SG-A1: Model gerçekten tek bir eşik mi?

Önceki incelemeler 400.000 rastgele girdide modelle eşik kuralının aynı kararı verdiğini göstermişti. Örnekleme her zaman küçük bir şüphe bırakır. Bu yüzden modelin bütün karar hücrelerini çıkardım.

**Neden mümkün?** Denetleyici bir akış için yalnızca iki bağımsız değer ölçüyor: hız `r` ve ortalama paket boyutu `s`. Modelin dört girdisi bunlardan üretiliyor **[Kod: `detection.py`, `inference_api.py`]**:

| Girdi | 128 bayttan küçük paketler | Diğerleri |
| --- | --- | --- |
| Flow Pkts/s | r | r |
| Flow Byts/s | 0 | r × s |
| Pkt Size Avg | 0 | s |
| Flow IAT Mean | 1.000.000 / r | 1.000.000 / r |

Ağaçlar girdileri yalnızca sabit sınırlarla karşılaştırır. İki komşu sınır arasında yanıt değişmez, bu yüzden her hücreden bir nokta yeterlidir.

**Sonuç [Ölçüm, `decision_surface.py`]:**

| Bölge | Hücre sayısı | Karar |
| --- | ---: | --- |
| Küçük paket, 0,94–16.529 paket/sn | 2 | Hepsi normal |
| Küçük paket, 16.529 paket/sn üstü | 52 | Hepsi saldırı |
| Küçük paket, 0,94 paket/sn altı | 43 | Düzensiz: saldırı ve normal birbirini izliyor |
| 128 bayt ve üstü, olabilecek bütün durumlar | 98 | Hepsi normal, en yüksek olasılık 0,09 |

![Karar eğrileri](figures/karar_egrileri.png)

Bunun anlamı:

- Saniyede 0,94 paketin altındaki düzensiz bölgeyi sabit kural (10 paket/sn altı her zaman normal) zaten kapatıyor.
- 50.000 paket/sn üstünü başka bir sabit kural saldırı sayıyor.
- **Modelin karar verdiği tek yer 10–50.000 aralığı ve orada tek bir sınırı var.** İçerik taşıyan paketlerde model hiçbir koşulda saldırı diyemiyor.

**Bulgunun sınırı:** Eşdeğerlik yalnızca canlı girdiler için geçerli. Veri setinin kendi satırlarında model eşikten daha iyi, çünkü orada dört değer birbirine bu kadar sıkı bağlı değil (bölüm 4).

## 2. Model hangi ilişkiyi öğrenmiş?

### Saldırı satırlarındaki "hız" bir saldırı hızı değil

Saldırı satırlarının %92,1'inde yalnızca üç paket var: giden bir, dönen iki. Muhtemelen bir bağlantı denemesi ve yanıtları **[Tahmin]**. Bu üç paket ortanca 84 mikrosaniye sürüyor. CICFlowMeter hızı paket sayısını süreye bölerek hesapladığı için **3 / 84 µs = 35.714 paket/sn** yazıyor. **[Ölçüm, `dataset_profile.py`]**

CSV'deki akışlara göre saldırgan **saniyede yaklaşık 10 bağlantı** denemiş (dakikada 598–599). Yani:

- Model, "35.714 paket/sn" derken saldırının şiddetini değil, aynı bilgisayardaki sanal ağda bir yanıtın ne kadar çabuk döndüğünü ölçüyor.
- Bu tempodaki bir saldırı bugün ağımıza yapılsa denetleyici saniyede yaklaşık 10 paket sayar ve model "normal" der. **Model, eğitildiği satırların canlı karşılığını tanıyamaz.**
- 16.529 eşiğinin gerçek saldırılarda işe yaraması bir rastlantı. Bu sayının ağ güvenliği açısından bir anlamı yok.

**Açık kalan nokta:** CSV'deki bütün saldırı akışları 22.098 paket ediyor, yayımlanan ham saldırı kaydı ise 384 MB. Makale de hızlı gönderim seçeneğinin (`--faster`) kullanıldığını yazıyor (K1). Kayıtta CSV'ye girmemiş çok trafik olmalı **[Varsayım]**. Saldırının gerçek hızı ancak ham kayıt incelenince kesinleşir. Yukarıdaki sonuçlar bundan etkilenmiyor, çünkü model yalnızca CSV'yi gördü.

### Aynı saldırı biraz daha yavaş bir ağda kaydedilseydi

Üç paketlik saldırı satırlarının (%92) yalnızca sürelerini değiştirdim. Bu, aynı saldırının yanıt süresi farklı bir ağda kaydedilmesine karşılık gelir. **[Ölçüm, `latency_shift.py`]**

| Üç paketin süresi | Flow Pkts/s | Hâlâ saldırı denen |
| ---: | ---: | ---: |
| 0,08 ms (veri seti) | 35.714 | %100 |
| 0,17 ms | 17.857 | %88,5 |
| 0,18 ms | 16.234 | %26,1 |
| 0,25 ms | 11.905 | %10,2 |
| 0,84 ms | 3.571 | %0,1 |
| 4,20 ms | 714 | %0 |

Yanıtın 0,1 milisaniye geç gelmesi algılamayı çökertiyor. Gerçek bir yerel ağda yanıt süreleri çoğunlukla 0,2 milisaniyenin üstündedir **[Tahmin]**.

### Karar mekanizmasının karmaşıklığı

- 150 ağaç, 3.220 düğüm, 1.685 yaprak. Ama yalnızca **99 farklı sınır** kullanılıyor: hız için 47, paketler arası süre için 50, bayt hızı ve boyut için birer tane.
- Bayt hızının tek sınırı 1,55 bayt/sn. Yani bu özellik "akışta içerik var mı?" sorusuna indirgeniyor.
- 1.535 bölünmenin 1.436'sı hız ve paketler arası süreyle ilgili. Canlıda bu ikisi aynı bilginin iki yazılışı.

## 3. Özelliklerin katkısı

Eğitimde kullanılmayan 1.247 satırda, eğitilmiş modele soru sorularak ölçüldü. **[Ölçüm, `feature_use.py`]**

| Özellik | Kazançtaki payı | Ortalama SHAP etkisi (log-odds) | Karıştırılınca doğruluk | Tek başına ROC-AUC |
| --- | ---: | ---: | ---: | ---: |
| Flow IAT Mean | %66,3 | 3,80 | %65,1 | 0,934 |
| Flow Pkts/s | %24,3 | 1,91 | %91,1 | 0,930 |
| Flow Byts/s | %6,7 | 1,72 | %85,5 | 0,903 |
| Pkt Size Avg | %2,8 | 0,81 | %99,0 | 0,903 |

Hiçbir özellik karıştırılmadan doğruluk %99,4. En önemli özellik olan Flow IAT Mean canlıda ölçülmüyor, hızdan türetiliyor (`1 / r`). Yani modelin en çok güvendiği girdi canlıda bağımsız bilgi taşımıyor.

## 4. Basit kurallarla karşılaştırma

![Basit kurallar](figures/basit_kurallar.png)

Kurallar ölçümden önce yazıldı, veriye göre ayarlanmadı. **[Ölçüm]**

- **Kaydın tarihine bakmak %100, hedef porta bakmak %99,9 doğruluk veriyor.** İki sınıf iki ayrı günde kaydedildiği için veri seti saldırıyı değil kayıtları ayırıyor.
- Model, canlı eşik kuralından veri setinde %3,9 puan iyi. Farkın kaynağı 281 uzun saldırı akışı (iki dakika süren, saniyede bir paketten yavaş akışlar). Canlıda bu bölge 10 paket/sn kuralıyla kapalı, dolayısıyla bu üstünlük **canlıya hiç yansımıyor**.
- Modelin kuraldan üstün olduğu, canlıda ortaya çıkabilecek tek bir durum bulamadım.

## 5. Modelin payı ile kuralların payı ayrılabiliyor mu?

Evet. Her olayın gerekçesi kaydediliyor. Aşama 2.5'in 12 laboratuvar senaryosundaki 87 olay **[Ölçüm]**:

| Kararı veren | Olay |
| --- | ---: |
| Model (yani 16.529 eşiği) | 22 |
| Bağlantı denemesi sayacı | 24 |
| Göndericinin toplamı | 15 |
| 50.000 sabit sınırı | 5 |
| Diğer kurallar (taklit adres, port sınırı, aşırı yük) | 21 |

Modelin 22 kararının tamamını eşik kuralı da verirdi (bölüm 1). Bu yüzden **sistemin bugünkü başarısının ölçülebilir kısmı bütünüyle kurallara ait**.

## 6. İlk eğitimin yöntemi

### Eğitim kümesi kesin olarak belirlendi

XGBoost her düğümde, oraya düşen eğitim satırlarının ağırlık toplamını saklar. Bu sayı, aday bir eğitim kümesi için hazır modelden yeniden hesaplanabilir. Sonuç **[Ölçüm, `training_forensics.py`]**:

| Aday eğitim kümesi | Uyuşan düğüm |
| --- | ---: |
| **Defterdeki ayrım: %80, `random_state=42`, sınıf oranı korunarak (4.986 satır)** | **3.220 / 3.220** |
| Aynısı, sınıf oranı korunmadan | 123 / 3.220 |
| %85, sınıf oranı korunarak | 454 / 3.220 |
| Bütün satırlar | 15 / 3.220 |

Model kesinlikle defterdeki %80'lik kümeyle eğitilmiş. Veri dosyası da Mendeley'de yayımlanan dosyayla aynı (SHA-256 `b24bf115…`), yani kaynak doğrulandı.

### %80/%20 ile README'deki %15 arasındaki fark

İkisi farklı işler. Defter modeli %80 ile eğitip %20'de sınamak için bölmüş. README ise hazır modeli sonradan, ayrı bir betikle, yeniden seçilen %15'lik bir kümede değerlendirmiş. Bu betik depoda yok **[Kod]**. Betik olmadığı için iki olası ayrımı denedim. Yayımlanan beş sayının beşini de yalnızca biri üretiyor **[Ölçüm]**:

| Ölçü | README | Yeniden hesap (%15, `random_state=42`, sınıf oranı korunmadan) |
| --- | ---: | ---: |
| Doğruluk | 99,6 | 99,57 |
| Kesinlik | 99,2 | 99,24 |
| Duyarlılık | 100 | 100,00 |
| F1 | 99,6 | 99,62 |
| ROC-AUC | 1,000 | 0,99995 |

**Bu 935 satırın 795'i (%85,0) eğitimde kullanılmış.** Yalnızca görülmemiş 140 satırda doğruluk %98,6.

### Gerçek değer nedir?

| Değerlendirme | Satır | Doğruluk |
| --- | ---: | ---: |
| Eğitim satırları | 4.986 | %99,64 |
| README'nin kümesi | 935 | %99,57 |
| Defterin ayırdığı %20 | 1.247 | %99,44 (Wilson %95 aralığı 98,9–99,7) |
| Ayrılan %20'den, eğitimde aynısı bulunmayan satırlar | 569 | %99,12 (kesinlik %91,1) |

Bu sayıların hiçbiri başka bir saldırıda veya ağda ne olacağını söylemez. Bütün saldırı satırları tek kayda ait olduğu için **bağımsız saldırı örneği sayısı 6.233 değil, 1**.

### Sızıntı ve ezberleme

- Saldırı satırlarının dört özelliği yalnızca 392 farklı değer alıyor (3.554 satırda). Ayrılan saldırı satırlarının **%92,8'inin aynısı eğitim kümesinde de var**. **[Ölçüm]**
- Klasik anlamda ezberleme (eğitimde çok iyi, ayrılan satırlarda kötü) görünmüyor: %99,64 ve %99,44. Sorun, iki kümenin aynı kayıttan gelmesi. Rastgele satır ayrımı bunu gizler. Aynı yöntem hatası literatürde yaygın: sızıntıya dayanıklı ayrımla bir çalışmada F1 0,997'den 0,596'ya düşmüş **[Kaynak: K3]**.

### 6.234 ile 6.233 arasındaki fark

Dosyanın son satırında tek bir `0x1A` karakteri ve 83 virgül var. Bu, DOS'un eski dosya sonu işaretidir, kayıt değildir. Dosyaların Windows'un `copy` komutuyla birleştirildiğine işaret eder **[Tahmin]**. Veri setinin makalesi de 6.233 kayıt yazıyor **[Kaynak: K1]**, Mendeley sayfası ise 6.234 satır diyor. Defterlerdeki temizlik bu satırı doğru biçimde siliyor.

### Defterin diğer noktaları

| Konu | Değerlendirme |
| --- | --- |
| XGBoost hücresinin çıktısı | `FileNotFoundError`. **Defterde XGBoost başarısının kanıtı yok.** Yukarıdaki %99,44 benim hesabım |
| Random Forest hücresi | Çalışmış: %98,48. Model dosyası saklanmadığı için yeniden denetlenemiyor |
| İki modelin karşılaştırması | 1.247 satırda 7 ve 19 hata. Tek ayrım, tek kayıt, sıralama için yeterli değil |
| Veri temizleme | Sonsuz ve eksik değerlerin silinmesi doğru. Yinelenen satırlar için bir şey yapılmamış |
| Etiket dönüşümü | Doğru. Özellik seçme defterlerinde ise `LabelEncoder` DDOS'a 0, Normal'e 1 veriyor, yorum satırı tersini söylüyor. Skorların büyüklüğünü etkilemiyor |
| Özellik seçimi | ANOVA ve karşılıklı bilgi bütün veride, ayrımdan önce hesaplanmış (küçük bir sızıntı). Flow Byts/s en düşük ANOVA skorunu almıştı (36), denetleyicide bulunabildiği için seçilmiş |
| Hiperparametreler | Elle seçilmiş: 150 ağaç, derinlik 5, öğrenme hızı 0,1. Ayrı doğrulama kümesi yok |
| Dışa aktarma | JSON doğru seçim. Yanındaki yedek `.pkl` kod çalıştırabildiği için kullanılmamalı |
| Tekrarlanabilirlik | Ayrım ve model yeniden kurulabiliyor. Kitaplık sürümleri yazılmamış, model dosyasından XGBoost 3.2.0 olduğu görülüyor |

## 7. LSTM

Bulgular kendi NumPy hesabımla çıkarıldı. Defterin karmaşıklık matrisi bir satır farkla yeniden elde edildi: [[394, 7], [4, 529]], defterde [[394, 7], [3, 530]]. **[Ölçüm, `lstm_check.py`]**

- **Zaman serisi yok.** Pencereler, dosyada art arda duran on *farklı* akıştan oluşuyor. Dosyada bütün normal satırlar önce, bütün saldırılar sonra geldiği için 6.223 pencerenin yalnızca 9'unda iki sınıf birlikte bulunuyor.
- **Sıra önemsiz.** İlk dokuz satır karıştırıldığında kararların %99,6'sı değişmiyor.
- **Ağır sızıntı.** Pencereler birer satır kaydırılıp sonra rastgele bölünmüş. Test pencerelerinin %90,7'sinin on satırından dokuzu bir eğitim penceresinde de var. Ölçekleyici test satırlarını da görmüş.
- **Canlı davranışı.** Küçük paketlerde yalnızca 23.353–318.879 paket/sn arasında alarm veriyor. 128 bayt ve üstünde hiç vermiyor. Sakin bir akış saldırıya dönüşünce alarm 30.000 paket/sn'de sekizinci, 49.000'de beşinci ölçümde geliyor. 20.000'de hiç gelmiyor.
- **Kırılgan sınır.** Küçük paketlerde 10–20.000 paket/sn aralığının tamamında olasılık 0,85–0,87. Karar sınırı 0,88. Sınır 0,03 düşük seçilseydi neredeyse her küçük paketli akış saldırı sayılacaktı. Üstelik bu sınır, defterde **sınama kümesine bakılarak** seçilmiş.

LSTM Docker kurulumunda kullanılmıyor **[Kod]**. Anlamlı bir işlevi yok.

## 8. Genelleme

Mevcut model farklı ağlara genellenemez. Dayanaklar:

1. Bir saldırı kaydı, bir saldırgan, bir hedef, bir araç, bir port. **[Ölçüm]**
2. Yanıt süresindeki 0,1 milisaniyelik değişiklik algılamayı %100'den %26'ya düşürüyor. **[Ölçüm]**
3. Normal trafik gerçek internetten, saldırı sanal ağdan geliyor. Sınıflar arasındaki fark ağların farkıyla karışık. **[Kaynak: K1]**
4. Daha büyük ve çeşitli veri setlerinde bile başka ağda sınanan modellerin ortalama MCC değeri %94,6'dan %29,4'e düşüyor. **[Kaynak: K2]**

## 9. Model kapalıyken ne kayboluyor?

| Yetenek | Model kapalıyken | Dayanak |
| --- | --- | --- |
| Küçük paketli saldırıyı bulma | Aynı. Denetleyici 16.500 sınırını kendisi uyguluyor, aradaki 29 paket/sn dışında fark yok | **[Kod: `control_channel.py`]** |
| Diğer bütün korumalar | Aynı | **[Kod]** |
| Paneldeki olasılık değeri | Gösterilmiyor | **[Kod]** |
| Olayların panele ulaşması | **Gecikir.** Raporlar da yapay zekâ servisi üzerinden gönderiliyor. Servis dönene kadar diskte bekliyorlar, laboratuvarda hiçbiri kaybolmadı | **[Kod: `inference_api.py`]**, **[Ölçüm]** |

Son satır mimari bir gariplik: Yapay zekâ servisi bugün model olarak değil, panele giden yol olarak vazgeçilmez.

## 10. Öneri

- XGBoost dosyası **karşılaştırma tabanı ve belge** olarak saklansın, geliştirilmesine zaman harcanmasın.
- Bütün yeni modeller bu modelle değil, **ayarlanmış eşik kuralıyla** yarışsın.
- LSTM servisi ve üç kopya model dosyası için kaldırma kararı 3D'de verilsin.
- README'deki başarı tablosu düzeltilsin. Önerdiğim metin [yönetici özetinde](00_YONETICI_OZETI.md#senden-karar-bekleyen-konular).
