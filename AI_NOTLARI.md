# AI Notları — BugHunter AI

Bu dosya proje geliştirme sürecinde yapay zekâ entegrasyonu ve AI kullanımına dair notları takip etmek için oluşturulmuştur.

## Güncel Durum (Aşama 1)

- Henüz yapay zekâ (LLM / API) entegrasyonu **eklenmemiştir**.
- Gelen Python kaynak kodları bu aşamada çalıştırılmaz ve herhangi bir dış servise gönderilmez.

## Planlanan Yapay Zekâ Aşaması (İleriki Aşama)

- Statik analiz motoru (`ast` tabanlı) tamamlandıktan sonra opsiyonel olarak eklenecektir.
- AI katmanı, yalnızca statik analiz bulgularına ek açıklama ve çözüm önerisi üretmek için tasarlanacaktır.
- API anahtarı `.env` dosyasından okunacak ve hiçbir gizli bilgi GitHub'a yüklenmeyecektir.
- Testler dış servise bağımlı olmaması için sahte (mock) sağlayıcıyla çalıştırılacaktır.
