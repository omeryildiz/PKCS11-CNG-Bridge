# Kullanım kılavuzu

## 1. Ön koşullar ve kapsam

Bu sürüm mevcut RSA (2048–4096 bit) ve ECDSA (P-256/P-384/P-521) anahtarlarıyla
imzalama içindir. Anahtarlar üreticinin aracıyla, test ortamında SoftHSM ile ya da
CNG üzerinden (`NCryptCreatePersistedKey` + `NCryptFinalizeKey`) token'da üretilebilir
ve `NCryptDeleteKey` ile silinebilir. `NCryptImportKey` ile PKCS#8 ya da BCRYPT özel
anahtar blob'u token'a aktarılabilir. Taşınabilir olarak üretilmiş bir anahtar, güvenilir
bir AES KEK ile sarılarak başka bir token'a taşınabilir. Bridge özel anahtarı hiçbir zaman
düz metin olarak dışa aktarmaz.

Açık ve özel anahtar nesneleri aynı, boş olmayan `CKA_ID` değerine sahip olmalıdır.
Aynı ID'ye sahip birden fazla açık/özel anahtar belirsizdir ve reddedilir. Açık
anahtar login olmadan okunabilmelidir. Özel anahtarda `CKA_SIGN=true` gerekir.
Modül ilgili imza mekanizmasını desteklemelidir. `CKA_ALWAYS_AUTHENTICATE=true`
anahtarlar ve PIN-pad/protected authentication path bu sürümde desteklenmez.

Bir provider yapılandırması tek modül ve tek token etiketi seçer. Etiket birden
fazla takılı token'la eşleşirse seçim reddedilir. PKCS#11 modülü uygulama içinde
çalışan güvenilir native koddur; üretici modülünü ve bağımlılıklarını yönetici
kontrolündeki konumlarda tutun. Windows için 64-bit modül gerekir.

## 2. Linux: otomatik entegrasyon testi

Repo kökünden:

```sh
sudo apt-get install build-essential cmake ninja-build libsofthsm2-dev softhsm2 opensc openssl python3
cmake --preset default -DPKCS11_CNG_SOFTHSM_TESTS=ON
cmake --build --preset default
ctest --preset default
```

Bu test gerçek PKCS#11 çağrılarını SoftHSM üzerinde çalıştırır. Sisteminizdeki
mevcut SoftHSM yapılandırmasını değiştirmez; geçici token dizinini test sonunda
siler. RSA, üç EC eğrisi, üç özet algoritması, hatalı istekler ve eşzamanlı oturumlar
kontrol edilir. SoftHSM modülü otomatik bulunamazsa yapılandırmaya
`-DSOFTHSM_MODULE=/tam/yol/libsofthsm2.so` ekleyin.

Yalnızca birim testleri için `-DPKCS11_CNG_SOFTHSM_TESTS=OFF` kullanın. Linux'ta
NCrypt/KSP çağrısı çalışmaz; bu test Windows katmanının doğrulaması değildir.

## 3. Linux: kendi token'ınızla imzalama

```sh
./build/bridge-cli list /tam/yol/uretici-pkcs11.so 'Token Etiketi'
```

Çıktı sütunları: hex anahtar ID'si, algoritma, bit sayısı ve etiket. Örnekteki `01`
yerine kendi liste çıktınızdaki ID'yi yazın. PIN'i komut satırına eklemeyin.

```sh
openssl dgst -sha256 -binary belge.txt > belge.sha256
# RSA PKCS#1 v1.5:
./build/bridge-cli sign /tam/yol/uretici-pkcs11.so 'Token Etiketi' 01 SHA256 PKCS1 0 belge.sha256 imza.bin
# RSA-PSS; SHA-256, MGF1-SHA256 ve 32 bayt salt:
./build/bridge-cli sign /tam/yol/uretici-pkcs11.so 'Token Etiketi' 01 SHA256 PSS 32 belge.sha256 imza-pss.bin
# ECDSA; 02 örnek bir EC anahtar ID'sidir:
./build/bridge-cli sign /tam/yol/uretici-pkcs11.so 'Token Etiketi' 02 SHA256 ECDSA 0 belge.sha256 imza-ec.bin
```

Her CLI işlemi PIN'i terminalde gizleyerek ister. Girdi **belgenin kendisi değil,
32/48/64 baytlık SHA-256/384/512 özeti** olmalıdır. ECDSA çıktısı CNG/PKCS#11 biçimi
olan sabit genişlikli `r || s` değeridir; ASN.1 DER değildir. RSA çıktısı big-endian
imza baytlarıdır. RSA-PSS MGF özeti, imzalanan özet algoritmasıyla aynıdır.

Token'da aynı ID'ye bağlı tek bir sertifika varsa:

```sh
./build/bridge-cli certificate /tam/yol/uretici-pkcs11.so 'Token Etiketi' 01 sertifika.der
```

Bu komut login gerektirmeyen, okunabilir bir `CKO_CERTIFICATE` nesnesi bekler.
CLI yeni sertifika veya özel anahtar oluşturmaz.

## 4. Windows: derleme

Gereksinimler: Windows x64, MSVC C++17 araçları, Windows SDK, CMake 3.25+, Ninja;
resmi `ncrypt_provider.h` ve `bcrypt_provider.h` CPDK başlıkları; PKCS#11
`pkcs11.h`, `pkcs11t.h`, `pkcs11f.h` başlıkları.

Resmi CPDK başlıkları [Microsoft win32metadata deposunda](https://github.com/microsoft/win32metadata/tree/d31cac6680cadbaf39045301128048baccec92d2/generation/WinSDK/AdditionalHeaders/cpdk),
PKCS#11 başlıkları [OASIS deposunda](https://github.com/oasis-tcs/pkcs11/tree/b5ecd251d63ec4bb6a73d9677c4099bcd03c18e6/published/2-40-errata-1)
yer alır. İndirdiğiniz başlıkları repo dışında tutun; Windows SDK'yı derleyici
kurulumundan alın. CI aynı resmi kaynakların sabit revizyonlarını kullanır.

**x64 Native Tools Command Prompt for Visual Studio** içinden PowerShell açın,
repo köküne geçin ve gerçek başlık dizinlerini verin:

```powershell
.\scripts\build.ps1 `
  -CpdkIncludeDirectory 'C:\SDK\CPDK\Include' `
  -Pkcs11IncludeDirectory 'C:\SDK\pkcs11' `
  -Configuration Release
```

`build` dizini başka bir sistem/derleyici/generator tarafından oluşturulmuşsa yeni
bir checkout veya temiz bir derleme dizini kullanın. Script derler ve CTest'i
çalıştırır; herhangi bir adım başarısızsa durur.

Çıktılar: `PKCS11KSP.dll`, `bridge-register.exe`, `bridge-certificate.exe`,
`bridge-cng-test.exe`, `bridge-cli.exe` ve test programları. ABI testi token veya
yönetici kaydı gerektirmez. Token ile uçtan uca test ayrı çalıştırılır.

## 5. Windows: kurulum ve CNG testi

**Yönetici olarak açılmış 64-bit PowerShell** ile:

```powershell
.\scripts\install.ps1 `
  -ModulePath 'C:\Vendor\pkcs11.dll' `
  -TokenLabel 'Token Etiketi'
```

Script provider DLL'ini `%WINDIR%\System32` altına kopyalar, HKLM yapılandırmasını
oluşturur ve CNG provider'ını kaydeder. Var olan kurulumu otomatik üzerine yazmaz.
Üreticinin modülü, bağımlılıkları ve token yapılandırması ayrıca hazır olmalıdır.
PIN hiçbir dosyaya veya registry değerine kaydedilmez.

Ardından normal kullanıcı terminalinde:

```powershell
.\build\bridge-cli.exe list 'C:\Vendor\pkcs11.dll' 'Token Etiketi'
.\build\bridge-cng-test.exe 01
```

Test programı NCrypt üzerinden anahtarı açar; PIN girmeden imza boyutu ve kısa
buffer davranışını denetler; gerçek imzada Windows kimlik bilgisi penceresi açılır.
**Parola alanına token PIN'ini girin; kullanıcı adı alanı dikkate alınmaz.**
İmza bağımsız BCrypt açık anahtarıyla doğrulanır; değiştirilmiş imza ve özel anahtar
dışa aktarma reddedilir. RSA için PKCS#1 ve PSS birlikte test edilir. EC için mevcut
EC anahtar ID'siyle programı tekrar çalıştırın.

Bu komutların başarılı sonuç vermesi Windows doğrulamasının bir parçasıdır;
mevcut Linux sonucu Windows testinin yerine geçmez.

## 6. Uygulamanızdan kullanım

CNG çağrı sırası:

```text
NCryptOpenStorageProvider("PKCS11 CNG Bridge")
NCryptOpenKey(hex CKA_ID veya benzersiz CKA_LABEL, NCRYPT_MACHINE_KEY_FLAG)
[isteğe bağlı] NCryptSetProperty(NCRYPT_PIN_PROPERTY, UTF-16 PIN + sonlandırıcı)
NCryptSignHash(..., önce boyut sorgusu, sonra çıktı buffer'ı)
NCryptFreeObject(key)
NCryptFreeObject(provider)
```

`NCryptSignHash`, RSA için `BCRYPT_PKCS1_PADDING_INFO` + `NCRYPT_PAD_PKCS1_FLAG`
veya `BCRYPT_PSS_PADDING_INFO` + `NCRYPT_PAD_PSS_FLAG` kabul eder. ECDSA için
padding bilgisi `nullptr`, padding bayrakları sıfır olmalıdır. SHA-256/384/512
özetleri desteklenir. PIN property set işlemi hemen login yapar; PIN saklanmaz.
Çağıran uygulama kendi PIN buffer'ını işlem sonrasında temizlemelidir.

Servisler ve `NCRYPT_SILENT_FLAG` kullanan uygulamalar PIN penceresi açamaz;
önce `NCRYPT_PIN_PROPERTY` ile login yapmalıdır. Login, PKCS#11 gereği aynı
proses/token oturumları arasında ortaktır. Başka bir prosesin CLI login'i sizin
uygulamanızı login yapmış saymaz. Yanlış PIN otomatik tekrar denenmez.

AD CS gibi bir servis sessiz bayrak kullanmadan imza isterse köprü, servisin ekranını
kimse göremediği için pencere açmaz ve PIN'i en çok 10 dakika bekler. Bu sürede
yönetici olarak açılmış bir PowerShell'de şunu çalıştırın:

```powershell
.\build\bridge-pin.exe
```

Araç PIN bekleyen programı, dosya yolunu ve hesabını gösterir. Doğru programsa `e`
yazıp User PIN'i girin; PIN ekranda görünmez ve kaydedilmez. PIN yanlışsa aracı
yeniden çalıştırın. Süre dolarsa işlem `NTE_UI_REQUIRED` ile biter. Servis her
yeniden başladığında PIN'i tekrar girmeniz gerekir.

.NET için repo içindeki örnek:

```powershell
.\scripts\dotnet-smoke.ps1 -KeyId 01
```

Bu örnek `CngKey.Open` ve RSA/ECDSA CNG sınıflarıyla imza oluşturup doğrular.
Windows üzerinde çalıştırılması bekleyen kabul testlerindendir.

Pencereli bir örnek uygulama da var: `bridge-demo.exe` yalnızca CNG çağrılarıyla
token'daki anahtarları listeler, yeni anahtar üretir ve dosya imzalar. Kaynak kodu ve
gösterim adımları [examples/cng-demo/README.md](../examples/cng-demo/README.md) içinde.

## 7. Windows sertifika deposu ve SignTool

Anahtarınızın açık kısmıyla eşleşen, uygun kullanım uzantılarına sahip DER X.509
sertifikasını hazırlayın. Normal kullanıcı olarak:

```powershell
.\build\bridge-certificate.exe 01 .\sertifika.der
```

Araç sertifikanın açık anahtarını token anahtarıyla karşılaştırır. Eşleşirse
`CurrentUser\My` deposuna sertifikayı ekler ve `CERT_KEY_PROV_INFO` ile KSP/anahtar
ID'sine bağlar. Mevcut aynı sertifikayı otomatik değiştirmez. Sertifikayı token'a
yazmaz; token sertifikası okuma ve Windows'a sertifika ekleme ayrı işlemlerdir.

Kod imzalama için uygun sertifikanız varsa, **bir test dosyasında**:

```powershell
signtool sign /sha1 SERTIFIKANIN_SHA1_THUMBPRINTI /fd SHA256 .\test-uygulamasi.exe
signtool verify /pa /v .\test-uygulamasi.exe
```

Bu SignTool akışı henüz Windows'ta doğrulanmadı. Sertifika zinciri, EKU, uygulamanın
PIN/sessiz çalışma davranışı ve üretici modülünün koşulları ayrıca geçerli olur.
SignTool uyumluluğu, temel NCrypt testinin başarılı olmasından tek başına çıkarılamaz.

## 8. Kaldırma ve yükseltme

Provider'ı kullanan uygulamaları kapatın. Yönetici 64-bit PowerShell'de:

```powershell
.\scripts\uninstall.ps1
```

Kayıt, KSP DLL'i ve bridge yapılandırması kaldırılır. Token anahtarları,
üretici modülü ve Windows sertifikaları silinmez. İlişkili sertifikaları gerekirse
Windows sertifika yöneticisinden ayrıca kaldırın. Yükseltme için eski kurulumu
kaldırıp yeni sürümü kurun. Yapılandırma değişikliklerinden sonra istemci prosesini
yeniden başlatın; bridge modül nesnelerini proses ömrü boyunca paylaşır.

## 9. Hata ayıklama

| Belirti | Kontrol |
|---|---|
| Modül yüklenemiyor | Mutlak yol, dosya/bağımlılıklar, x64 mimari, erişim izinleri |
| Token yok veya etiket belirsiz | Tam etiket, token bağlantısı, aynı etiketli ikinci token |
| Anahtar bulunamadı | Hex CKA_ID veya etiket, aynı etiketli ikinci anahtar, eşleşen açık/özel nesneler, görünür açık anahtar |
| İmzada `NTE_PERM` | Açık anahtarda `CKA_VERIFY`, özel anahtarda `CKA_SIGN` TRUE olmalı (yalnızca şifre çözme anahtarı imza atamaz) |
| `NTE_SILENT_CONTEXT` | Aynı proseste önce PIN property'siyle login |
| `SCARD_W_WRONG_CHV` / `SCARD_W_CHV_BLOCKED` | Yanlış/kilitli PIN; otomatik yeniden denemeyin |
| `NTE_NOT_SUPPORTED` | Mekanizma, eğri, always-authenticate veya kapsam dışı işlem |
| Sertifika eşleme başarısız | DER biçimi, açık anahtar eşleşmesi, mevcut aynı sertifika |

Windows'ta bekleyen tam liste: [Windows kabul testleri](windows-testing.md).
