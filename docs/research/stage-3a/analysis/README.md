# Çözümleme betikleri

Aşama 3A'daki bütün ölçümler bu betiklerle yapıldı. **Hiçbiri model eğitmez**, üretim kodunu veya model dosyalarını değiştirmez, ağa paket göndermez. Çıktıları [results/](results/) klasöründe.

| Betik | Yanıtladığı soru | Süre |
| --- | --- | ---: |
| `dataset_profile.py` | Veri setinde ne var, değerler nasıl hesaplanmış? | 1 sn |
| `training_forensics.py` | Model hangi satırlarla eğitildi, yayımlanan sayılar neyi ölçüyor? | 10 sn |
| `decision_surface.py` | Model canlıda hangi kararları verebilir? | 5 sn |
| `feature_use.py` | Hangi girdi ne kadar etkili, basit kurallar ne yapıyor? | 6 sn |
| `latency_shift.py` | Aynı saldırı başka hızda bir ağda tanınır mıydı? | 2 sn |
| `lstm_check.py` | LSTM neyi öğrenmiş, canlıda ne yapar? | 12 sn |
| `telemetry_cost.py` | Ölçmenin ve yeni özelliklerin bedeli nedir? | 17 sn |
| `inference_cost.py` | Bir tahmin ne kadar sürer? | 45 sn |
| `figures.py` | Grafikler | 5 sn |

Ortam: Python 3.12, projenin `constraints.txt` sürümleri, ayrıca `matplotlib` ve `h5py`. Depo klasöründen çalıştırılır:

```powershell
python docs/research/stage-3a/analysis/training_forensics.py "TCP-SYNC DATASET.csv" xgboost_model.json
```

Veri dosyası depoda değil: [10.17632/236bd4cjmk.2](https://doi.org/10.17632/236bd4cjmk.2), CC BY 4.0, SHA-256 `b24bf115c226025a476e1d65efca23e8c43186932ea484881983f26dc9128d59`.

Süre ölçümleri bilgisayara bağlıdır. Sonuçlar 16 mantıksal çekirdekli bir dizüstünde, başka ağır iş çalışmazken alındı.
