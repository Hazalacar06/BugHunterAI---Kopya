# Test Notları — BugHunter AI

Bu dosya proje test stratejisini ve çalıştırılan test sonuçlarını kaydetmek için tutulur.

## Test Ortamı ve Veritabanı İzolasyonu

- Testler `.venv` içindeki `pytest` ile çalıştırılır.
- `tests/conftest.py` içindeki `app` fixture'ı, pytest'in `tmp_path` klasöründe geçici `test_bughunter.db` oluşturur.
- Gerçek veritabanı (`instance/bughunter.db`) testler sırasında kesinlikle değiştirilmez.

## Aşama 1 Test Kapsamı (`tests/test_api.py`)

- `GET /`: API adı ve endpoint listesi kontrolü (`200`)
- `POST /api/v1/analyses`: Kayıt oluşturma (`201`), zorunlu alanlar (`id`, `source_code`, `status`, `created_at`, `updated_at`, `findings`), `Location` başlığı
- Güvenlik: Gönderilen tehlikeli Python kodunun çalıştırılmadığının doğrulanması
- `GET /api/v1/analyses` ve `GET /api/v1/analyses/<id>`: Listeleme ve tek kayıt görüntüleme (`200`)
- `PUT /api/v1/analyses/<id>`: Kayıt ve `updated_at` güncelleme (`200`)
- `DELETE /api/v1/analyses/<id>`: Kayıt silme (`204`, boş gövde) ve ilişkili `findings` kayıtlarının `ON DELETE CASCADE` ile silinmesi
- Doğrulama: Boş/eksik/hatalı tipte `source_code` (`400`), boyut sınırı aşımı (`400`), geçersiz/bozuk JSON ve yanlış `Content-Type` (`400`), geçersiz `status` (`400`)
- Bulunamayan kayıt ve geçersiz ID: `404` JSON hata yanıtı
- Test veritabanı izolasyonu doğrulaması

## Çalıştırma Komutu

```powershell
.\.venv\Scripts\pytest.exe -v
```

## Aşama 1 Test Sonuçları (2026-12-20)

- **pytest (`tests/test_api.py`):** `13 passed in 1.07s` (çıkış kodu: `0`)
  - Python: `3.12.10` (`C:\Users\Asus\Desktop\BugHunterAI\.venv\Scripts\python.exe`)
  - pytest: `8.4.2`
- **Canlı sunucu doğrulaması (`http://127.0.0.1:5000`, geçici DB ile):**
  - `GET /` → `200`
  - `POST /api/v1/analyses` → `201` (`status: "pending"`, `findings: []`)
  - `GET /api/v1/analyses` → `200` (`count=1`)
  - `GET /api/v1/analyses/1` → `200` (`status: "pending"`)
  - `PUT /api/v1/analyses/1` → `200` (`status: "clean"`)
  - `DELETE /api/v1/analyses/1` → `204` (`len=0`)
  - `GET /api/v1/analyses/9999` → `404`
  - `POST /api/v1/analyses` (boş `source_code`) → `400`
  - `POST /api/v1/analyses` (bozuk JSON) → `400`
- **Hata / engel:** Yok.

## Aşama 2 Test Sonuçları (2026-12-20)

- **Toplam pytest (`tests/test_api.py` + `tests/test_analyzer.py`):** `27 passed in 1.69s` (çıkış kodu: `0`)
  - Mevcut Aşama 1 testleri: `13/13 PASSED`
  - Yeni Aşama 2 testleri: `14/14 PASSED`
- **Aşama 1 testlerinde yapılan zorunlu uyum güncellemeleri:**
  - `test_create_analysis_returns_201_and_required_fields`: analiz motoru entegre edildiği için temiz kodda beklenen `status` değeri `"pending"` yerine `"clean"` olarak güncellendi.
  - `test_delete_cascades_findings_in_sqlite`: `"x = 1 / 0"` kodunda analiz motoru `UNU001` (kullanılmayan `x`) bulgusu ürettiğinden sabit `== 1` yerine `== initial_count + 1` kontrolü eklendi.
- **Yeni test kapsamı (`tests/test_analyzer.py`):**
  - Temiz kod, sözdizimi hatası (`SYN001`), tanımsız değişken/fonksiyon (`UND001`, `UND002`), kullanılmayan değişken (`UNU001`), boş ve geniş `except` (`EXC001`, `EXC002`), `eval`/`exec` çalıştırılmadan tespit (`SEC001`, `SEC002`), hardcoded secret ve `os.environ.get` istisnası (`SEC003`), kullanılmayan import (`UNU002`), ulaşılamayan kod (`FLW001`), şüpheli karşılaştırmalar (`CMP001`), uzun fonksiyon ve kod kalitesi kuralları (`QUA001`–`QUA004`), yanlış pozitif azaltma (`from math import *`, `model.eval()`), `GET /api/v1/rules`, SQLite `findings` kalıcılığı ve `PUT` ile yeniden analiz.


## Aşama 2 Ek Doğrulama ve Aşama 3 Test Sonuçları (2026-12-20)

- **Aşama 2 doğrulaması:**
  - Toplam kural sayısı: `16` (en az 14 gereksinimi karşılanıyor).
  - Her bir kural (`SYN001`–`QUA004`) örnek Python koduyla tek tek doğrulandı; tamamı beklenen `rule_id` ve `status` değerini üretti.
  - Bulguların SQLite `findings` tablosuna doğru yazıldığı geçici DB sorgusuyla doğrulandı (`UNU002`, `SEC001`).
- **Aşama 3 pytest sonucu (`tests/test_api.py` + `tests/test_analyzer.py` + `tests/test_search.py`):**
  - **`39 passed in 10.02s`** (çıkış kodu: `0`)
  - Aşama 1 (`test_api.py`): `13/13 PASSED`
  - Aşama 2 (`test_analyzer.py`): `14/14 PASSED`
  - Aşama 3 (`test_search.py`): `12/12 PASSED`
- **İlk çalıştırmada yakalanıp düzeltilen hata:**
  - `test_search_is_case_insensitive_including_turkish`: Python'da `'İ'.casefold()` ifadesi `'i\u0307'` ürettiğinden `SÖZDİZİMİ` araması `sözdizimi` ile eşleşmedi. `db.py` içindeki `_safe_casefold()` fonksiyonuna `.replace("İ", "i").replace("I", "i")` normalizasyonu eklenerek düzeltildi.
- **Yeni test kapsamı (`tests/test_search.py`):**
  - Filtresiz listeleme, metin araması (`source_code`, `rule_id`, `description`), büyük/küçük harf duyarsız (ASCII ve Türkçe) arama, `severity` / `category` / `status` filtreleri, çoklu ve aynı bulgu üzerinde bileşik filtreleme, eşleşmeyen arama (`[]`), SQL injection ve `%` joker karakter güvenliği, geçersiz filtre değerleri (`400`), `GET /api/v1/analyses/search` eşitliği ve test DB izolasyonu.
