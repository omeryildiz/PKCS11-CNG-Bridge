# PKCS11-CNG-Bridge: PKCS#11 token'larını Windows CNG'ye bağlayan KSP

[English](README.md) · [Ayrıntılı kullanım kılavuzu](docs/usage.tr.md)

Windows'ta CNG kullanan bir uygulama (NCrypt, .NET `CngKey`, sertifika deposu) bu köprü
sayesinde PKCS#11 token'ındaki RSA ve ECDSA anahtarlarıyla imza atabilir, anahtar
üretebilir, içe aktarabilir ve RSA-OAEP ile şifre çözebilir. Özel anahtar işlemleri
her zaman token'da yapılır. Yazılımda çalışan yedek bir özel anahtar yolu yoktur, PIN
hiçbir yere kaydedilmez.

```
Uygulama (bridge-demo, kendi programınız, .NET ...)
   │  NCrypt çağrıları: NCryptOpenKey, NCryptSignHash, NCryptFinalizeKey ...
   ▼
PKCS11KSP.dll ── "PKCS11 CNG Bridge" sağlayıcısı (System32, ayarlar HKLM'de)
   │  PKCS#11 çağrıları: C_Login, C_Sign, C_GenerateKeyPair, C_Decrypt ...
   ▼
Üreticinin PKCS#11 modülü (Windows testlerinde softhsm2-x64.dll 2.5.0)
   ▼
Token (testlerde "bridge-test"): özel anahtar burada kalır
```

Windows'ta kurulum ve kullanım adımları: [docs/usage.tr.md](docs/usage.tr.md)

## İçindekiler

1. [Bileşenler](#1-bileşenler)
2. [Klasör yapısı](#2-klasör-yapısı)
3. [Ön koşullar](#3-ön-koşullar)
4. [Hızlı başlangıç](#4-hızlı-başlangıç)
5. [Çalıştırma](#5-çalıştırma)
6. [Doğrulama](#6-doğrulama)
7. [Çıktılar](#7-çıktılar)
8. [Sonuçlar ve bulgular](#8-sonuçlar-ve-bulgular)
9. [Temizleme](#9-temizleme)
10. [Sorun giderme](#10-sorun-giderme)
11. [Belgeler](#11-belgeler)

## 1. Bileşenler

| Bileşen | Görevi | Nerede? |
| --- | --- | --- |
| **pkcs11_bridge** | PKCS#11 modülünü yükler, token'ı etiketiyle seçer, oturum ve PIN girişini yönetir, imza / üretme / içe aktarma / sarma işlemlerini yapar | `src/pkcs11/`, `src/crypto/` (statik kütüphane, Linux ve Windows) |
| **PKCS11KSP.dll** | Windows'un anahtar depolama sağlayıcısı (KSP). CNG çağrılarını `pkcs11_bridge`'e çevirir, gerekince PIN penceresini açar | `src/windows/ksp.cpp` |
| **bridge-register.exe** | Sağlayıcıyı CNG'ye kaydeder ve kaydı siler | `src/windows/register.cpp` |
| **bridge-certificate.exe** | Eşleşen bir DER sertifikayı CurrentUser\My deposuna, token'daki anahtara bağlı olarak ekler | `src/windows/certificate.cpp` |
| **bridge-cli** | CNG olmadan doğrudan PKCS#11 ile listeleme, imza, üretme, silme, şifre çözme | `tools/bridge_cli.cpp` |
| **bridge-pin.exe** | AD CS gibi masaüstü olmayan bir servis PIN beklerken yöneticinin PIN'i girdiği araç | `tools/bridge_pin.cpp`, `src/windows/pin_channel.cpp` |
| **bridge-demo.exe** | Pencereli örnek uygulama: anahtar listeler, üretir, dosya imzalar. Sadece CNG çağırır | `examples/cng-demo/` |
| **Kurulum betikleri** | Derleme, kurulum, kaldırma, .NET denemesi | `scripts/*.ps1` |
| **Test programları** | Birim testleri, ABI testi, CNG uçtan uca testi, mekanizma matrisi, eşzamanlılık testleri, PIN kanalı testi, imza süresi ölçümü | `tests/` |

| Kurulumdan sonra | Değer |
| --- | --- |
| Sağlayıcı adı | `PKCS11 CNG Bridge` |
| DLL | `%WINDIR%\System32\PKCS11KSP.dll` |
| Ayarlar | `HKLM\SOFTWARE\PKCS11-CNG-Bridge` içinde `ModulePath` ve `TokenLabel` |
| Anahtar adları | Küçük harfli hex `CKA_ID`. Bu ID'de anahtar yoksa benzersiz `CKA_LABEL` ile de açılır |

| Kullanılan sürümler | |
| --- | --- |
| Proje | 0.2.0 |
| C++ / CMake | C++17, CMake 3.25+, Ninja |
| Windows derlemesi | MSVC (Visual Studio 18 Build Tools), Windows SDK 10.0.28000 |
| CPDK başlıkları | `ncrypt_provider.h`, `bcrypt_provider.h`, microsoft/win32metadata `d31cac6` |
| PKCS#11 başlıkları | OASIS v2.40 errata 1, oasis-tcs/pkcs11 `b5ecd25` |
| Windows test modülü | SoftHSM2 2.5.0 x64 |
| CI | GitHub Actions, `ubuntu-24.04` ve `windows-2025` |

## 2. Klasör yapısı

```
.
├── README.md / README.tr.md     İngilizce ve Türkçe README
├── CMakeLists.txt               bütün hedefler; KSP yalnızca Windows/MSVC'de
├── CMakePresets.json            "default" preset'i (Ninja, Debug, build/)
├── AGENTS.md                    geliştirme kuralları
├── IMPLEMENTATION_PLAN.md       yapılan adımlar ve eksik kanıtlar
├── THREAD_SAFETY_HANDOFF.md     thread güvenliği işinin devir notu
├── CHANGELOG.md, CONTRIBUTING.md, SECURITY.md, LICENSE
├── .github/workflows/build.yml  Linux ve Windows CI
├── include/                     pkcs11/ ve crypto/ başlıkları
├── src/
│   ├── pkcs11/                  backend.cpp, module_loader.cpp, error_mapper.cpp
│   ├── crypto/                  algoritma kayıt listesi (RSA, ECDSA)
│   └── windows/                 ksp.cpp, ksp.def, pin_channel.cpp, register.cpp, certificate.cpp
├── tools/                       bridge_cli.cpp (bridge-cli), bridge_pin.cpp (bridge-pin)
├── examples/cng-demo/           bridge-demo.exe ve Türkçe kılavuzu
├── scripts/                     build.ps1, test.ps1, install.ps1, uninstall.ps1, dotnet-smoke.ps1
├── tests/
│   ├── unit/                    algorithm_registry_tests, backend_tests
│   ├── integration/             Linux SoftHSM testi (session_tests.cpp, softhsm.py)
│   ├── strict_ecdsa_shim.cpp    uzun ECDSA özetini reddeden test modülü
│   └── windows/                 abi_tests, cng_smoke, mechanism_tests, concurrency_tests, gate_shim,
│                                pin_channel_tests, sign_benchmark
├── research/paper/              bildiri taslağı (LaTeX)
└── docs/                        mimari, yapılandırma, uyumluluk, tehdit modeli, Windows testleri, Türkçe kılavuz
```

## 3. Ön koşullar

| Gereken | Neden? |
| --- | --- |
| Windows 10/11 **x64** | KSP ve kurulum betiği yalnızca x64 hedefliyor |
| MSVC C++17 araçları ve Windows SDK | KSP'yi derlemek için. "x64 Native Tools" ortamında çalıştırılır |
| CMake 3.25+ ve Ninja | Derleme |
| Resmi CPDK başlıkları (`ncrypt_provider.h`, `bcrypt_provider.h`) | KSP arayüzü bu başlıklardan alınır, repoda kendi tanımımız yok. Repo dışında tutulur ([indirme yeri](docs/usage.tr.md#4-windows-derleme)) |
| PKCS#11 başlıkları (`pkcs11.h`, `pkcs11t.h`, `pkcs11f.h`) | OASIS v2.40. Repo dışında tutulur |
| x64 PKCS#11 modülü ve bir token | Ör. SoftHSM2 2.5.0 ve `bridge-test` adlı bir token. Gerçek kullanımda üreticinin DLL'i |
| Yönetici hakkı | `install.ps1` ve `uninstall.ps1` System32'ye ve HKLM'ye yazar |
| Linux için: `build-essential cmake ninja-build libsofthsm2-dev softhsm2 opensc openssl python3` | Taşınabilir kısmın derlenmesi ve SoftHSM entegrasyon testi |

Token'ın kullanıcı PIN'ini bilmeniz gerekir. Mekanizma matrisi test anahtarlarını
oluştururken SO PIN'i de ister. Bu yüzden yalnızca atılabilir bir test token'ında
çalıştırın.

## 4. Hızlı başlangıç

Ayrıntılar ve her adımın açıklaması: [docs/usage.tr.md](docs/usage.tr.md).

**Windows**

```powershell
# 1. x64 Native Tools ortamında, repo kökünden: derle ve CTest'i çalıştır
.\scripts\build.ps1 -CpdkIncludeDirectory 'C:\SDK\CPDK' -Pkcs11IncludeDirectory 'C:\SDK\pkcs11'

# 2. Yönetici 64-bit PowerShell: sağlayıcıyı kur
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 `
  -ModulePath 'C:\SoftHSM2\lib\softhsm2-x64.dll' -TokenLabel 'bridge-test'

# 3. Normal kullanıcı: token'ı ve anahtarları gör, CNG üzerinden bir imza dene
$env:SOFTHSM2_CONF = 'C:\SoftHSM2\etc\softhsm2.conf'   # yalnızca SoftHSM için
.\build\bridge-cli.exe list C:\SoftHSM2\lib\softhsm2-x64.dll bridge-test
.\build\bridge-cng-test.exe 01
```

`bridge-cng-test` imza sırasında Windows'un kimlik bilgisi penceresini açar. PIN'i
parola alanına yazın, kullanıcı adı alanı kullanılmaz.

SoftHSM ile yeni bir test token'ı gerekiyorsa:
`softhsm2-util --init-token --free --label bridge-test` (SO PIN ve kullanıcı PIN'i sorar).

**Linux** (yalnızca taşınabilir kısım ve SoftHSM entegrasyon testi):

```sh
cmake --preset default -DPKCS11_CNG_SOFTHSM_TESTS=ON
cmake --build --preset default
ctest --preset default
```

## 5. Çalıştırma

**Kendi uygulamanızdan (CNG)**

```
NCryptOpenStorageProvider(L"PKCS11 CNG Bridge")
NCryptOpenKey(hex CKA_ID ya da benzersiz CKA_LABEL, NCRYPT_MACHINE_KEY_FLAG)
NCryptSignHash / NCryptDecrypt / NCryptExportKey (yalnızca açık anahtar)
NCryptCreatePersistedKey + NCryptFinalizeKey   (token'da yeni anahtar)
NCryptImportKey                                (PKCS#8, BCRYPT RSA/ECC özel blob'ları)
```

- İlk gerçek imzada PIN penceresi açılabilir. Sessiz çalışan bir servis önce
  `NCRYPT_PIN_PROPERTY` ile giriş yapmalıdır. `NCRYPT_SILENT_FLAG` verilmişse pencere
  hiç açılmaz.
- AD CS gibi masaüstü olmayan bir servis sessiz bayrak kullanmadan imza isterse köprü
  pencere açmaz ve PIN'i en çok 10 dakika bekler. PIN'i yönetici PowerShell'de
  `.\build\bridge-pin.exe` ile girin. PIN saklanmadığı için servis her yeniden
  başladığında tekrar gerekir.
- C# örneği ve sertifika / SignTool akışı: [docs/usage.tr.md](docs/usage.tr.md) §6–7.

**Örnek uygulama**

```powershell
$env:SOFTHSM2_CONF = 'C:\SoftHSM2\etc\softhsm2.conf'
.\build\bridge-demo.exe
```

Pencerede anahtarlar listelenir, yeni anahtar üretilir ve seçilen dosya imzalanır.
Her CNG çağrısı alttaki işlem kaydına yazılır. Gösterim adımları:
[examples/cng-demo/README.md](examples/cng-demo/README.md).

**bridge-cli (CNG olmadan, doğrudan PKCS#11)**

```powershell
.\build\bridge-cli.exe list     MODÜL TOKEN
.\build\bridge-cli.exe sign     MODÜL TOKEN ID|ETİKET SHA256|SHA384|SHA512 PKCS1|PSS|ECDSA SALT özet.bin imza.bin
.\build\bridge-cli.exe generate MODÜL TOKEN ETİKET RSA2048|RSA3072|RSA4096|P-256|P-384|P-521 SIGN|DECRYPT
.\build\bridge-cli.exe delete   MODÜL TOKEN ID|ETİKET
.\build\bridge-cli.exe decrypt  MODÜL TOKEN ID|ETİKET SHA256|SHA384|SHA512 şifreli.bin açık.bin
```

PIN, terminalde ekrana yazılmadan istenir. RSA-PSS için `PSS 32` (SHA-256), ECDSA için
`ECDSA 0` kullanın. ECDSA imzası DER değil, sabit uzunlukta `r || s` biçimindedir.

## 6. Doğrulama

| Kontrol | Nasıl? | Beklenen |
| --- | --- | --- |
| Derleme ve CTest (Windows) | `cmake --preset default`, `cmake --build --preset default`, `ctest --preset default` | `100% tests passed, 0 tests failed out of 5` |
| Derleme ve CTest (Linux) | Aynı komutlar, `-DPKCS11_CNG_SOFTHSM_TESTS=ON` ile | 3/3; SoftHSM testi 15 imzayı OpenSSL ile doğrular |
| Kurulum | `install.ps1` | `Installed PKCS11 CNG Bridge (x64). PINs are requested at runtime and are not saved.` |
| Token'daki anahtarlar | `bridge-cli list ...` | Her satırda ID, tür, uzunluk, etiket |
| CNG ile imza | `bridge-cng-test.exe <ID>` | İmza BCrypt ile doğrulanır; bozulmuş imza ve özel anahtar dışa aktarma reddedilir |
| Mekanizma matrisi | `bridge-mechanism-tests.exe --provision`, sonra `--report rapor.md` | `107 GECTI, 0 KALDI, 0 HENUZ YOK, 13 ATLANDI` (SoftHSM2 2.5.0) |
| Eşzamanlılık | Köprü `test-gate-shim.dll` ile kurulur, `bridge-concurrency-tests.exe` | `Özet: 9 GECTI, 0 KALDI` ([adımlar](docs/windows-testing.md#concurrency-thread-safety)) |
| Örnek uygulama | `bridge-demo.exe` ile üret, imzala | Kayıtta `BCryptVerifySignature → başarılı`, dosyanın yanında `.sig` |
| Temiz kapanış | Program kapandıktan sonra `Get-Process bridge-demo` | Çıktı yok; olay günlüğünde `softhsm2-x64.dll` çökmesi yok |
| İmza süresi | `bridge-sign-benchmark.exe` (PIN'i bir kez sorar) | Altı anahtar türünde doğrudan PKCS#11, arka uç ve köprü için ortanca ve %95 süreleri |

Mekanizma ve eşzamanlılık testleri ile imza süresi ölçümü kurulu bir köprü ve token
gerektirdiği için CTest'te değildir, elle çalıştırılır:
[docs/windows-testing.md](docs/windows-testing.md).

## 7. Çıktılar

Derleme `build/` altına yazar:

| Dosya | İçerik |
| --- | --- |
| `PKCS11KSP.dll` | KSP. `install.ps1` bunu System32'ye kopyalar |
| `bridge-register.exe` | Kayıt aracı (`register`, `unregister`, `--check`) |
| `bridge-certificate.exe` | Sertifika bağlama: `bridge-certificate HEX_ID sertifika.der` |
| `bridge-cli.exe` | PKCS#11 komut satırı aracı |
| `bridge-pin.exe` | PIN bekleyen servise PIN gönderen yönetici aracı |
| `bridge-demo.exe` | Pencereli örnek uygulama |
| `bridge-cng-test.exe` | CNG uçtan uca testi |
| `bridge-mechanism-tests.exe` | Mekanizma matrisi, Markdown raporu yazar |
| `bridge-concurrency-tests.exe` | Thread güvenliği testleri |
| `bridge-sign-benchmark.exe` | İmza süresi ölçümü |
| `test-gate-shim.dll`, `strict-ecdsa-shim.dll` | Yalnızca testler için PKCS#11 ara modülleri. Gerçek kurulumda kullanılmaz |
| `pkcs11_bridge_tests.exe`, `backend_tests.exe`, `ksp_abi_tests.exe`, `pin_channel_tests.exe` | CTest'in çalıştırdığı testler |

Çalışırken oluşanlar:

| Dosya / yer | İçerik |
| --- | --- |
| `<dosya>.sig` | `bridge-demo`'nun attığı ham imza |
| `--report` ile verilen dosya | Mekanizma matrisinin GECTI / KALDI / ATLANDI tablosu |
| Token'daki `mt-*` nesneleri | `--provision` ile oluşturulan test anahtarları ve KEK |
| CurrentUser\My | `bridge-certificate` ile eklenen sertifikalar |

## 8. Sonuçlar ve bulgular

Windows sonuçları Windows 11 Pro 10.0.26300, SoftHSM2 2.5.0 x64 ve `bridge-test`
token'ı ile alındı. Linux sonuçları ayrıca verilmiştir.

| | Sonuç |
| --- | --- |
| Linux, CTest + SoftHSM testi (30 Aralık, CI) | 3/3. RSA-2048, P-256/384/521 ile 15 imza OpenSSL ile doğrulandı; yanlış PIN, eksik token / anahtar, bozuk imza durumları denendi |
| Windows, CTest (30 Aralık) | 5/5 (`ksp_abi_tests` ve `pin_channel_tests` dahil) |
| Windows, mekanizma matrisi (30 Aralık) | **107 GECTI, 0 KALDI, 0 HENUZ YOK, 13 ATLANDI**. Başlangıçta 62 / 0 / 35 / 1 idi |
| Windows, eşzamanlılık (30 Aralık) | **9 GECTI, 0 KALDI**: PIN penceresi açıkken başka işler beklemiyor, aynı anda PIN isteyen thread'ler tek pencere görüyor, 40 paralel imza doğrulanıyor |
| Windows, örnek uygulama (23 Aralık) | Listeleme, RSA ve ECDSA üretme, aynı adın reddi (`0x8009000F`), imza ve BCrypt doğrulaması, PIN iptali geçti |
| Windows, kapanış (24 Aralık) | Düzeltmeden önce her çıkışta çökme ve ~22 sn bekleme; sonra 0 koduyla 0,1–1 sn |
| Windows Server 2022, AD CS | Bağımsız kök CA, anahtarını köprü üzerinden token'da üretti (önce RSA-2048, sonra ECDSA P-256), sertifika verdi ve CRL imzaladı. SHA-384, SHA-512 ve RSA-PSS, yanlış PIN, PIN'in girilmemesi, token'ın yokluğu ve sunucunun yeniden başlatılması da denendi. Ayrıntılar: [#10](https://github.com/omeryildiz/PKCS11-CNG-Bridge/issues/10) |
| Windows, imza süresi (30 Aralık) | Ölçüm anahtarları dışında 44 nesne bulunan token'da köprü, ortanca süreyi doğrudan PKCS#11'e göre altı anahtar türünde 3,1–3,2 ms uzattı. Başka nesne içermeyen token'da fark 0,60–0,66 ms |
| CI (30 Aralık) | Linux 3/3, Windows 5/5 |

Testi yapılmamış olanlar: .NET, Windows sertifika deposu, certutil, SignTool, etki
alanına bağlı (Enterprise) CA, kilitli PIN ve gerçek bir donanım HSM'i. Bunlar için
uyumluluk iddiası yoktur ([docs/compatibility.md](docs/compatibility.md)).

| # | Bulgu | Durum |
| --- | --- | --- |
| B1 | SoftHSM 2.5 OAEP'te yalnızca SHA-1 kabul ediyor (2.6.1 ve 2.7.0 da öyle). SHA-2 OAEP şifre çözme bu token'la doğrulanamıyor | 12 satır ATLANDI. SHA-2 OAEP destekleyen bir token'da denenmeli |
| B2 | SoftHSM uzun ECDSA özetini kendisi kısaltıyor, köprünün kısaltması görünmüyor | `strict-ecdsa-shim.dll` ile çalıştırılınca satır GECTI. Varsayılan çalıştırmada 1 satır ATLANDI |
| B3 | Program kapanırken Windows SoftHSM'i köprüden önce kapatıyor; köprünün geç gelen `C_Finalize` / `C_CloseSession` çağrısı süreci çökertiyordu (`0xC0000409`). `bridge-cng-test`, `certutil`, PowerShell ve demo etkileniyordu | Düzeltildi: modül ve handle tabloları kapanışta silinmiyor, temizliği Windows yapıyor ([docs/architecture.md](docs/architecture.md)) |
| B4 | CNG'de anahtar için "görünen ad" özelliği yok. Liste hex `CKA_ID` gösteriyor; üretirken verilen ad `CKA_LABEL` olarak kaydediliyor ve anahtar bu adla açılabiliyor | Listede etiketin gösterilmesi karar bekliyor. Demo, o oturumda verilen adları ayrı bir sütunda gösteriyor |
| B5 | `actions/checkout` SHA-256 kullanan repoyu SHA-1 olarak hazırlıyor, CI commit'i bulamıyordu | Düzeltildi: CI kodu `git init --object-format=sha256` ile indiriyor |
| B6 | PIN penceresini açan thread, pencere açıkken tekrar PIN isterse kendini bekleyerek kilitlenirdi | O thread hemen `NTE_UI_REQUIRED` alıyor. Eşzamanlılık testinde var |
| B7 | AD CS kurulumu 267 numaralı uyarıyla bitiyor. AD CS anahtara Windows erişim izni yazmak istiyor, köprü bunu desteklemiyor | Kurulum tamamlanıyor ve CA imza atabiliyor |
| B8 | AD CS'ye PIN verilmezse servis yaklaşık 20 dakika sonra duruyor. Köprü `NTE_UI_REQUIRED` döndürdüğü halde olay günlüğünde `NTE_NOT_SUPPORTED` yazıyor | Nedeni bulunamadı |

Kapsam dışı olanlar (açıkça hata döner): özel anahtarı düz metin dışa aktarma, PKCS#1 v1.5
ve dolgusuz RSA şifre çözme, etiketli OAEP, anahtar anlaşması, `CKA_ALWAYS_AUTHENTICATE`,
PIN-pad ve token çıkarılıp takılınca kendiliğinden yeniden bağlanma.

## 9. Temizleme

Köprüyü kullanan programları kapatın, sonra yönetici 64-bit PowerShell'de:

```powershell
# Kaydı, System32'deki DLL'i ve HKLM ayarlarını kaldırır
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall.ps1
```

Token'daki anahtarlar, üreticinin modülü ve CurrentUser\My'deki sertifikalar silinmez.

```powershell
# Mekanizma matrisinin oluşturduğu mt-* nesnelerini siler, diğerlerine dokunmaz
.\build\bridge-mechanism-tests.exe --cleanup

# Örnek uygulamada üretilen bir anahtarı siler (demo'da silme düğmesi yok)
.\build\bridge-cli.exe delete C:\SoftHSM2\lib\softhsm2-x64.dll bridge-test <ID>

# Derleme çıktıları
Remove-Item -Recurse -Force .\build
```

Bağlanan sertifikaları gerekirse Windows sertifika yöneticisinden (`certmgr.msc`)
ayrıca kaldırın.

## 10. Sorun giderme

| Belirti | Sebep | Çözüm |
| --- | --- | --- |
| `running scripts is disabled on this system` | PowerShell betik engeli | `powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 ...` (yalnızca bu çalıştırma için) |
| `Provider already installed. Uninstall it and close its clients before upgrading.` | Eski sürüm kurulu | Önce `uninstall.ps1`, sonra `install.ps1` |
| `Existing configuration found; review it before reinstalling.` | HKLM'de eski ayar kalmış | `HKLM\SOFTWARE\PKCS11-CNG-Bridge`'i kontrol edin, `uninstall.ps1` ile kaldırın |
| Derlemede `LNK1104` (`bridge-demo.exe` ya da DLL açılamıyor) | Dosya çalışan bir programda açık | Programı kapatın, `Get-Process bridge-demo` boş dönsün |
| Program kapanırken ~20 sn bekliyor, olay günlüğünde `softhsm2-x64.dll`, `0xC0000409` | Kapanış düzeltmesinden (B3) önceki DLL kurulu | Yeni derlemeyi kaldırıp yeniden kurun |
| Token bulunamıyor / `NTE_DEVICE_NOT_READY` | Etiket yanlış, token takılı değil ya da SoftHSM ayar dosyasını bulamıyor | `TokenLabel`'ı kontrol edin; SoftHSM için `$env:SOFTHSM2_CONF` ayarlayın |
| `NTE_BAD_KEYSET` | Ad hex ID ya da benzersiz bir etiket değil; aynı etiketli iki anahtar var | `bridge-cli list` ile ID'ye bakın |
| `NTE_EXISTS` (`0x8009000F`) | Bu adla bir anahtar zaten var | Başka bir ad verin |
| `NTE_PERM` ile imza reddi | Anahtarın rolü şifre çözme | İmza rolündeki bir anahtar kullanın |
| `NTE_SILENT_CONTEXT` | Sessiz çağrı, ama henüz giriş yapılmamış | Önce `NCRYPT_PIN_PROPERTY` ile giriş yapın |
| `NTE_UI_REQUIRED` | PIN penceresi açıkken aynı thread tekrar PIN istedi ya da servise 10 dakika içinde PIN verilmedi | İşi ayrı bir thread'de çalıştırın (`bridge-demo` öyle yapıyor). Serviste PIN'i `bridge-pin.exe` ile girin |
| AD CS başlarken ya da imza atarken cevap vermiyor | Servis PIN bekliyor | Yönetici PowerShell'de `bridge-pin.exe` ile PIN'i girin |
| `SCARD_W_WRONG_CHV` / `SCARD_W_CHV_BLOCKED` | Yanlış ya da kilitli PIN | Otomatik yeniden denemeyin; kilitliyse token'ın SO PIN'iyle açın |
| Matriste OAEP satırları ATLANDI | SoftHSM SHA-2 OAEP desteklemiyor (B1) | Hata değil; destekleyen bir token'da deneyin |
| CI'da `couldn't find remote ref` | `actions/checkout` SHA-256 repoyu desteklemiyor (B5) | `.github/workflows/build.yml`'deki "Checkout (SHA-256 repository)" adımını kullanın |

## 11. Belgeler

| Belge | İçerik |
| --- | --- |
| [docs/usage.tr.md](docs/usage.tr.md) | Derleme, kurulum, uygulamadan kullanım, sertifika / SignTool, kaldırma, hata kodları (Türkçe) |
| [examples/cng-demo/README.md](examples/cng-demo/README.md) | Örnek uygulama ve gösterim adımları (Türkçe) |
| [docs/architecture.md](docs/architecture.md) | Katmanlar, kilitler, modül ve oturum ömrü |
| [docs/configuration.md](docs/configuration.md) | HKLM ayarları, token seçimi, anahtar adları, PIN |
| [docs/compatibility.md](docs/compatibility.md) | Neyin hangi ortamda doğrulandığı, desteklenmeyenler |
| [docs/windows-testing.md](docs/windows-testing.md) | Windows kabul testleri, mekanizma matrisi, eşzamanlılık testi |
| [docs/threat-model.md](docs/threat-model.md) | Tehdit modeli |
| [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) | Yapılan adımlar ve hâlâ gereken kanıtlar |
| [THREAD_SAFETY_HANDOFF.md](THREAD_SAFETY_HANDOFF.md) | Thread güvenliği işinin kapsamı |
| [CHANGELOG.md](CHANGELOG.md) | Değişiklik listesi |
| [research/paper/main.tex](research/paper/main.tex) | Bildiri taslağı (Türkçe, LaTeX) |
| [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md) | Güvenlik ve katkı kuralları |
