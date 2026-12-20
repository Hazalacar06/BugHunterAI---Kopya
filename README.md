# BugHunter AI

Python kaynak kodlarını **çalıştırmadan** statik olarak analiz ederek olası yazılım hatalarını tespit eden, sınıflandıran, önem derecesini belirleyen ve çözüm önerileri sunan Flask + SQLite tabanlı REST API.

## Teknik Gereksinimler

- Python 3.12 (3.11+ uyumlu)
- Flask 3.1.3
- SQLite 3 (Python standart kütüphanesi `sqlite3`)
- pytest 8.4.2
- Git / GitHub

## Proje Yapısı (Aşama 2)

```text
BugHunterAI/
├── app.py               # Flask REST API uygulaması ve endpoint'ler
├── analyzer.py          # AST tabanlı statik analiz motoru (16 kural)
├── db.py                # SQLite bağlantı yönetimi ve CRUD işlemleri
├── schema.sql           # Veritabanı tabloları ve indeksler
├── requirements.txt     # Python bağımlılıkları
├── README.md            # Kurulum ve kullanım dokümantasyonu
├── AI_NOTLARI.md        # Yapay zekâ entegrasyon notları
├── TEST_NOTLARI.md      # Test stratejisi ve sonuç notları
├── tests/
│   ├── conftest.py      # pytest fixture'ları (ayrı geçici test DB)
│   ├── test_api.py      # REST API ve veritabanı testleri (13 test)
│   ├── test_analyzer.py # Statik analiz motoru ve entegrasyon testleri (14 test)
│   └── test_search.py   # Arama, filtreleme ve regresyon testleri (12 test)
└── screenshots/         # Proje ekran görüntüleri klasörü
```

## Geliştirme Durumu

- [x] **Aşama 0:** Proje hazırlığı, Python 3.12, `.venv`, Flask ve pytest kurulumu
- [x] **Aşama 1:** Temel REST API ve SQLite entegrasyonu
- [x] **Aşama 2:** Statik analiz motoru (`ast` tabanlı, 16 kural)
- [x] **Aşama 3:** Arama, filtreleme ve gelişmiş regresyon testleri
- [ ] **Aşama 4:** Yapay zekâ entegrasyonu *(opsiyonel)*

## Çalıştırma

```powershell
.\.venv\Scripts\Activate.ps1
python app.py
```

Sunucu varsayılan olarak `http://127.0.0.1:5000` adresinde başlar ve `instance/bughunter.db` veritabanını otomatik oluşturur.

## Endpoint Listesi (Aşama 3)

| Metot | Endpoint | Açıklama | Başarı Kodu |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | API adı ve endpoint listesi | `200` |
| `GET` | `/api/v1/rules` | Desteklenen statik analiz kurallarını listele | `200` |
| `POST` | `/api/v1/analyses` | Python kodunu statik analiz et ve kaydet | `201` |
| `GET` | `/api/v1/analyses` | Analiz kayıtlarını listele (`q`, `severity`, `category`, `status` destekli) | `200` |
| `GET` | `/api/v1/analyses/search` | Analiz kayıtlarında arama ve filtreleme yap (ortak sorgu mantığı) | `200` |
| `GET` | `/api/v1/analyses/<id>` | Tek analiz kaydını getir | `200` |
| `PUT` | `/api/v1/analyses/<id>` | Analiz kaydını güncelle (`source_code` değişirse yeniden analiz eder) | `200` |
| `DELETE` | `/api/v1/analyses/<id>` | Analiz kaydını sil | `204` |

## Testleri Çalıştırma

```powershell
.\.venv\Scripts\pytest.exe -v
```
