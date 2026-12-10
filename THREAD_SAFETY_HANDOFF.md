# Thread güvenliği düzeltmeleri — sonraki agent için devir notu

## Görev ve bu notun durumu

Kullanıcı aşağıdaki düzeltmeler için uygulama bilgilerini bir Markdown dosyasında
istedi. Bu not hazırlanırken uygulama kodu değiştirilmedi ve yeni test çalıştırılmadı.
Şimdiki talep yalnızca bu dosyanın hazırlanmasıdır; uygulamaya bu turda başlanmamalı.

Sonraki uygulama çalışmasının kapsamı:

1. Windows global handle kilidini yalnızca paylaşılan kayıtların yönetimine daralt.
2. Kilit bırakıldıktan sonra devam eden işlemlerde provider/key/backend nesnelerinin
   yaşam süresini güvenceye al.
3. PIN penceresini global handle ve PKCS#11 modül kilitlerinin dışında aç.
4. Değişen token/slot sayısına karşı güvenli, sınırlı yeniden denemeli slot sorgusu yaz.
5. Bu davranışları deterministik regresyon testleriyle doğrula.

İncelenen uygulama önceki çalışmanın `8bad2e9` commit'iyle biten halidir; uygulamaya
başlarken güncel HEAD ve kullanıcı değişikliklerini tekrar kontrol et. Aşağıdaki
satır numaraları bu sürüme aittir; fonksiyon isimleri esas alınmalıdır.

Bu dosya geliştirme görev/devir notudur. Kullanıcının not hazırlandıktan sonraki
açık "pushla" talebi, AGENTS.md içindeki görev dosyasını commit etmeme kuralına
bu dosya için istisna oluşturur. Bu yetki uygulama kodunu değiştirmeyi kapsamaz.
Bu notu hazırlamak için .gitignore veya başka bir dosya değiştirilmedi.

## Korunacak proje kuralları

- Özel anahtar işlemleri yalnızca PKCS#11 backend'inde kalır. Yazılım özel anahtar
  fallback'i ekleme. Açık anahtarla BCrypt doğrulaması ayrı, mevcut bir davranıştır.
- Windows KSP ABI'sini elle tanımlama. Resmi Windows SDK/CPDK başlıklarını kullan.
- Vendor DLL, PIN, credential veya üretilmiş binary commit etme. Bu görev notunun
  paylaşımı için yukarıda belirtilen açık kullanıcı istisnası geçerlidir.
- Taşınabilir değişiklikleri commit etmeden önce şu komutları başarıyla çalıştır:

  ```sh
  cmake --preset default && cmake --build --preset default && ctest --preset default
  ```

- Linux ve Windows sonuçlarını ayrı raporla. Mevcut konuşmadaki Windows KSP build
  ve runtime durumu doğrulanmamıştı; CI dosyasının bulunması başarılı CI kanıtı değildir.
- Kullanıcının önceki çalışma tercihi anlamlı aşamalarda ayrı commit oluşturmaktı.
  Not ilk hazırlanırken commit/push yapılmadı; sonrasında kullanıcı açıkça push
  istedi. Sonraki uygulamada güncel kullanıcı kapsamına uy.

## Mevcut mimari ve bulgular

### Windows: global kilit işlem boyunca tutuluyor

Dosya: `src/windows/ksp.cpp`.

- Satır 17–25: Provider, Key, Enumeration ve global kayıtlar.
- Satır 42–47: `boundary()` handles_mutex kilidini alıp callback'in tamamını çalıştırıyor.
- Satır 49–56: `provider()` shared_ptr döndürüyor; `key()` ise map içindeki `Key&`
  referansını döndürüyor. Bu referans bugünkü büyük kilide bağımlı.
- Satır 111–137: open_provider/open_key/free_provider/free_key/free_buffer.
- Satır 170–185: PIN property'si üzerinden login.
- Satır 187–221: enum_keys ve enum_algorithms; enumeration ilerleme durumu mutable.
- Satır 260–290: prompt_login ve sign_hash; CredUIPromptForCredentialsW global
  handles_mutex bırakılmadan çağrılıyor.

Sonuç: aynı prosesin bridge çağrıları, farklı provider veya anahtarlar kullansa bile
birbirini bekliyor. PIN penceresinin kullanıcıyı beklemesi veya bir vendor çağrısının
uzaması; özellik okuma, handle bırakma ve başka imzalama çağrılarını da bekletiyor.
Bu belirli bekleme davranışı kaynak kodundan görülüyor. Her çalıştırmada mutlaka
bir deadlock olduğu iddia edilmedi; reentrancy/lock-order testleri ayrıca gerekli.

### Backend: modül kilidi gerekli işlem bütünlüğünü koruyor

Dosya: `src/pkcs11/backend.cpp`.

- Satır 31–51: Module, modül mutex'i, C_Initialize ve C_Finalize sahipliği.
- Satır 55–63: acquire() canonical path ile ortak modül cache'ini yönetiyor.
- Satır 66–95: Backend açılışı/kapanışı ve login.
- Satır 179–218: sign() bütün işlem boyunca module_->mutex tutuyor; find,
  C_SignInit ve C_Sign aynı kritik bölümde.

Bu görevde modül kilidini kaldırma. Aynı PKCS#11 session üzerindeki çok adımlı
operasyonların birbirine karışmaması gerekir. Global Windows kilidini daraltmak,
aynı modüldeki HSM işlemlerini otomatik olarak paralelleştirmek anlamına gelmez.
Session pool veya geniş bir concurrency framework bu görevin şartı değildir.

### Slot sorgusunda kapasite/sayı yarışı var

Dosya: `src/pkcs11/backend.cpp`, constructor, satır 70–77.

Mevcut sıra: C_GetSlotList(..., nullptr, &count), slots(count),
C_GetSlotList(..., slots.data(), &count), ardından count kadar slots[i] erişimi.

İlk count sıfırken boş vektörün data() değeri nullptr olabilir. İki sorgu arasında
token takılırsa ikinci çağrı, slotları doldurmak yerine yeniden boyut sorgusu gibi
başarılı dönüp count'u büyütebilir. Kod boş vektörü count kadar dolaşabilir. İlk
sorguda dolu bir liste olup ikinci sorguda büyümesi de CKR_BUFFER_TOO_SMALL ile
hemen başarısız oluyor; kontrollü yeniden deneme yok.

Buradaki hotplug yarışı, bridge mutex'iyle engellenemez: fiziksel token durumu
bridge thread'lerinden bağımsız değişebilir.

## Önerilen uygulama yaklaşımı

### 1. Exception sınırı ile handle kilidini ayır

boundary()/call() tüm callback'lerde exception-to-SECURITY_STATUS dönüşümünü
korusun; callback'in tamamını otomatik kilitlemesin. Değişikliği yalnızca
boundary() satırından kilidi silerek yapma: bugün bütün yardımcılar bu kilide güveniyor.

Global kilit altında yapılacak işlemler:

- Provider/key/enum/buffer kayıtlarında lookup, üyelik/sahiplik doğrulama.
- İşlem için güçlü sahiplik referansını veya immutable snapshot'ı alma.
- Handle numarası üretme, kayıt ekleme/çıkarma ve kısa metadata güncellemeleri.

Global kilit altında yapılmayacak işlemler:

- Module yükleme, Backend oluşturma veya PKCS#11 çağrıları.
- PIN UI, kullanıcı bekleme ve login.
- BCrypt işlemleri, registry okuması ve uzun/büyük veri hazırlığı.
- Son referansın bırakılması sonucu Backend destructor/C_CloseSession çalışması.

Yeni yardımcıların kilidi kendisinin mi yoksa çağıranın mı aldığı açık olsun.
Aynı non-recursive mutex'i iç içe almamaya dikkat et. recursive_mutex'e geçmek bu
sorunun çözümü değildir; uzun süreli global kilidi ortadan kaldırmaz.

### 2. İşlem nesnelerinin ömrünü koru

Minimal seçenekler: key tablosunda shared_ptr<Key> tutmak veya Key'in immutable
alanlarıyla shared_ptr<Provider> içeren bir snapshot döndürmek. Mevcut `Key&`
referansını kilit dışında kullanma. Provider zaten shared_ptr<Backend> taşıyor.

Beklenen yaşam döngüsü:

- Callback handle'ı doğrulayıp güçlü referansını alır, global kilidi bırakır, işi yapar.
- FreeKey/FreeProvider handle'ı kısa kritik bölümde kayıttan çıkarır; sonraki lookup
  başarısız olur. Başlamış işlem kendi referansıyla güvenle tamamlanabilir.
- Çıkarılan nesneyi yerel güçlü referansa taşı ve son referansı kilit dışında bırak.
  `map.erase()` içinde destructor çalışması, C_CloseSession'ı global kilit altına
  geri taşımamalıdır.
- Anahtarın doğru provider'a ait olduğunu doğrulamaya devam et. Yanlış provider,
  geçersiz/eski handle ve çift free davranışlarını bozma.
- OpenKey/EnumKeys gibi iki aşamalı işlemler dışarıda I/O yaptıktan sonra sonucu
  kaydederken, provider bu sırada kapatıldıysa ne olacağını tanımla ve test et.
  Örneğin yayınlama anında provider'ın aynı nesne olarak hâlâ kayıtlı olduğunu
  doğrulayıp kapanmışsa kontrollü hata döndür. Boşa kayıtlı/erişilemeyen key yaratma.
- Provider önce serbest bırakıldığında mevcut key handle'larının sonradan
  temizlenebilmesi konusunu resmi CNG sözleşmesiyle kontrol et; leak yaratma.

Enumeration ve buffer kayıtlarını atlama:

- `Enumeration::next` için kısa global bölüm veya nesneye özel kilit kullan.
- Backend'den key listesini global kilit dışında al; enum state'in yaşamını koru.
- FreeBuffer ile enum state lookup/update yarışında dangling pointer oluşmasın.
- Allocation/kayıt/yayınlama başarısızlığında heap/enum state sızıntısı bırakma.
- Aynı caller-owned çıktı buffer'ını eşzamanlı kullanmak/serbest bırakmak, bridge'in
  iç nesne sahipliğiyle otomatik güvenli hale gelmez; test sözleşmesini ayır.

### 3. PIN penceresini işlem kilitlerinden çıkar

SignHash, key/provider sahipliğini aldıktan sonra kilitsiz çalışma bölümüne geçsin.
İlk backend imzalama denemesinden CKR_USER_NOT_LOGGED_IN gelirse modül kilidinin
exception unwinding ile bırakılmış olduğundan emin ol. Ancak bundan sonra UI aç.

- UI açıkken global handles_mutex ve module_->mutex tutulmasın.
- UI dönüşünden sonra backend.login kendi modül kilidini alsın; ardından kontrollü
  imzalama tekrarı yapılsın.
- NCRYPT_SILENT_FLAG yolu hiçbir koşulda pencere açmasın.
- Boyut sorgusu ve kısa buffer hatası login/imza/PIN UI tetiklemesin.
- Yanlış PIN'de otomatik tekrar döngüsü ekleme. Cancel ve hata dönüşlerini koru.
- PIN saklama/cache ekleme; geçici buffer temizliğini koru.
- Aynı token'a eşzamanlı birden fazla login isteği gelebileceğini değerlendir.
  Tek pencere koordinasyonu gerekiyorsa yalnızca ilgili auth akışına ait kısa
  durum koruması kullan; ilgisiz handle/metadata işlemlerini UI'ya bağımlı yapma.
  Bekleyen istekler ve UI reentrancy için davranışı açıkça tanımla/test et.

Yalnızca sign_hash değil, bütün callback ve helper çağrı yollarını gözden geçir:
get/set property, enum, export/verify ve free yollarında büyük kilit varsayımları var.

### 4. Slot listesini güvenli bir snapshot olarak al

- Gerekli slot sayısı ile ayrılan kapasiteyi ayrı değişkenlerde takip et.
- Her doldurma çağrısından önce count'u gerçekten ayrılmış kapasiteye ayarla.
- Kapasitesi sıfır olan buffer ile başarılı bir doldurma yapıldığını varsayma.
  İlk sorgu sıfırsa CKR_TOKEN_NOT_PRESENT ile kontrollü bitirmek veya sınırlı
  yeniden sorgulamak kabul edilebilir; sonsuz token bekleme döngüsü ekleme.
- CKR_BUFFER_TOO_SMALL durumunda boyutu yeniden sorgula/ayarla ve sınırlı sayıda
  yeniden dene. Örneğin 3–5 denemelik sınır yeterli; seçilen politikayı belgeye yaz.
- Her allocation öncesi mevcut 4096 slot sınırını koru. Başarılı dönüşte de bildirilen
  count'un kapasiteyi aşmadığını doğrula; güvenilmez sayıya göre indeksleme yapma.
- Başarılı doldurmadan sonra vektörü gerçekten dönen sayıya küçült; yalnızca bu
  elemanları dolaş. Sonuç sıfırsa açık token-not-present hatası ver.
- C_GetTokenInfo/C_OpenSession öncesinde token yeniden çıkarılabilir. Bu durumda
  kontrollü hata dönmesi yeterli; bu görevi genel hotplug/reconnect servisine büyütme.
- Etiket belirsizliği kontrolünü ve session açılışındaki hata temizliğini koru.

## Test planı ve kabul ölçütleri

### Linux/taşınabilir regresyonlar

Mevcut dosyalar:

- `tests/integration/session_tests.cpp`: dört thread, ayrı Backend/session'larla
  aynı modülü kullanıyor. Tekrarlı imza ve sıfır salt PSS de kontrol ediliyor.
- `tests/integration/softhsm.py`: geçici token, rastgele test PIN'leri ve 15 imza
  kombinasyonunun bağımsız OpenSSL doğrulaması.
- `tests/unit/backend_tests.cpp`: yardımcılar ve modül yolu kontrolleri.

Ek testler:

- Programlanabilir küçük bir test PKCS#11 modülü veya mevcut kodun minimal bir
  test seam'i ile slot listesi durumlarını deterministik üret. HSM takıp çıkarma
  zamanlamasına veya sleep'e dayalı test tek başına yeterli değildir.
- 0 slot → sonraki sorguda slot görünmesi: kontrollü sonuç, boş vektör erişimi yok.
- Slot sayısı artması/CKR_BUFFER_TOO_SMALL → yeniden deneme → başarı.
- Slot sayısı azalması/sıfıra düşmesi → doldurulan eleman sayısına uygun erişim.
- Sürekli değişim → deneme limiti sonunda hata; sonsuz döngü yok.
- 4096 üstü veya başarılı dönüşte kapasiteden büyük count → kontrollü ret.
- Aynı Backend üzerinde birden fazla imza ve ayrı Backend'lerin açılıp kapanması;
  C_SignInit/C_Sign çiftinin aynı session'da birbirine karışmaması.

Aşağıdaki komutla mevcut entegrasyonu etkinleştir; sonrasında zorunlu preset
configure/build/ctest dizisini çalıştır:

```sh
cmake --preset default -DPKCS11_CNG_SOFTHSM_TESTS=ON
cmake --build --preset default
ctest --preset default
```

Uygunsa yeni yarış testlerini ASan/TSan ile ayrıca çalıştır; sanitizer'ın vendor
modülünün içini veya Windows kodunu doğruladığı iddiasında bulunma. Geçici token
ve test PIN'leri repoya girmemeli; gerçek HSM üzerinde yanlış PIN testi yapma.

### Windows'a özel regresyonlar

Mevcut `tests/windows/abi_tests.cpp`, `tests/windows/cng_smoke.cpp`,
`scripts/dotnet-smoke.ps1` ve `docs/windows-testing.md` dosyalarını kullan/uyarla.
Resmi SDK/CPDK gereksinimini testler için de koru.

- Bir thread PIN UI'da beklerken başka thread'in provider/key property okuması ve
  ilgisiz handle açma/kapama işlemleri tamamlanabilmeli.
- UI çağrısının aynı thread'de tekrar provider'a girmesi senaryosunu mümkünse
  kontrollü bir test hook'u ile doğrula; non-recursive global kilit deadlock'u olmasın.
- Bir imzalama başlatılıp test modülü içinde bekletilirken key/provider free çağrısı
  yapılabilsin; devam eden işlemde UAF ve erken C_CloseSession oluşmasın.
- Aynı testte free sonrası yeni handle lookup kontrollü hata versin; iki kez free
  çökmesin. Nesne son aktif işlemden sonra yalnızca bir kez temizlensin.
- Bir modülde bloklanan vendor işlemi, bağımsız modül/metadata yolunu global
  Windows kilidi nedeniyle bloke etmesin. Aynı modülün PKCS#11 çağrılarının modül
  mutex'i nedeniyle beklemesi bu görevde beklenen davranıştır.
- Eşzamanlı enum ilerletme/free, invalid provider/key, buffer cleanup ve hata
  yollarında leak/dangling reference kontrol edilsin.
- Silent mod, size-only, kısa buffer, PIN cancel ve yanlış PIN semantiği korunsun.

Senkronizasyon testlerinde promise/future, barrier, condition_variable veya
Windows event kullan; testin kritik noktaya geldiğini doğrula. Başarıyı sırf
thread'lerin bir süre çalışıp çökmemesine bağlama. Hang testlerine süre sınırı koy.

## Kapsam sınırı ve teslim raporu

Bu düzeltmeler vendor DLL'inin kendi thread güvenliğini, başka kodun yaptığı
C_Finalize/logout çağrılarını veya süresiz vendor I/O'sunu çözmez. PKCS#11 login
proses/token genelinde paylaşılır; thread başına kimlik izolasyonu vaat etme.
Module cache ve proses/DLL kapanışı ayrıca incelenmesi gereken yaşam döngüsü
alanlarıdır; bu görev için yeni unload/reconnect mimarisi icat etme.

Teslimde hangi kilidin nerede tutulduğunu, işlem/free yarışının seçilen davranışını,
slot retry sınırını ve gerçekleşen test sonuçlarını açıkla. Windows build/runtime
çalıştırılamadıysa bunu açıkça yaz. Gerekirse `docs/architecture.md`,
`docs/compatibility.md`, `docs/threat-model.md` ve Windows kabul listesini fiili
sonuçlara göre güncelle. Yalnızca mutex varlığına dayanarak genel "sorunsuz" veya
"üretime hazır" sonucu verme.
