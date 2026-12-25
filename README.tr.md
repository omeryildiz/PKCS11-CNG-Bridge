# PKCS11-CNG-Bridge

[English](README.md) · [Ayrıntılı kullanım](docs/usage.tr.md)

Mevcut PKCS#11 RSA/ECDSA anahtarlarını Windows CNG uygulamalarına bağlayan
KSP projesi. Özel anahtar işlemleri yalnızca yapılandırılmış PKCS#11 modülünde
çalışır; yazılım özel anahtar geri dönüşü yoktur.

**Durum:** Linux backend'i gerçek SoftHSM imzalarıyla doğrulandı. Windows KSP,
kayıt/kaldırma, sertifika bağlantısı ve test araçları yazıldı; Windows derlemesi
ve çalışma testleri bu Linux ortamında yapılmadı. Üretim uyumluluğu iddiası yoktur.

## Linux'ta derleme ve test

CMake 3.25+, Ninja, C++17 derleyicisi ve PKCS#11 başlıkları gerekir.
Ubuntu/Debian test bağımlılıkları:

```sh
sudo apt-get install build-essential cmake ninja-build libsofthsm2-dev softhsm2 opensc openssl python3
cmake --preset default -DPKCS11_CNG_SOFTHSM_TESTS=ON
cmake --build --preset default
ctest --preset default
```

SoftHSM testi geçici dizinde kendi token'ını ve rastgele test PIN'lerini oluşturur;
mevcut token'larınıza dokunmaz. RSA PKCS#1/PSS, ECDSA P-256/P-384/P-521 ve
SHA-256/384/512 için 15 imzayı OpenSSL ile doğrular; hatalı istekleri ve eşzamanlı
oturum kullanımını da denetler. Test çıktıları/PIN'ler repoya eklenmez.

## Mevcut token ile kullanım

```sh
./build/bridge-cli list /tam/yol/uretici-pkcs11.so 'Token Etiketi'
openssl dgst -sha256 -binary belge.txt > belge.sha256
./build/bridge-cli sign /tam/yol/uretici-pkcs11.so 'Token Etiketi' 01 SHA256 PKCS1 0 belge.sha256 imza.bin
```

`01`, liste çıktısındaki hex `CKA_ID` değeridir. Bu ID'ye sahip anahtar yoksa ad,
benzersiz bir `CKA_LABEL` olarak da aranır; aynı etiketi taşıyan birden fazla anahtar
varsa reddedilir. İmzalama sırasında PIN terminalden
gizlenerek istenir. Token üzerinde aynı ID'ye sahip tek bir açık anahtar ve tek bir
özel anahtar bulunmalıdır; açık anahtar login öncesinde görünür olmalıdır.

## Windows

Windows x64, MSVC, resmi Windows SDK ve CPDK başlıkları gerekir. Başlıklar depoya
kopyalanmaz. `scripts/build.ps1` KSP'yi ve yardımcı programları derler;
`scripts/install.ps1` yönetici olarak provider'ı kaydeder.

```powershell
# x64 Native Tools ortamında, repo kökünden:
.\scripts\build.ps1 -CpdkIncludeDirectory 'C:\SDK\CPDK\Include' -Pkcs11IncludeDirectory 'C:\SDK\pkcs11'
# Yönetici olarak 64-bit PowerShell:
.\scripts\install.ps1 -ModulePath 'C:\Vendor\pkcs11.dll' -TokenLabel 'Token Etiketi'
# Normal kullanıcı olarak, mevcut anahtar ID'siyle:
.\build\bridge-cng-test.exe 01
```

Windows uygulaması provider adı olarak **`PKCS11 CNG Bridge`**, anahtar adı olarak
hex `CKA_ID` (o ID'de anahtar yoksa benzersiz `CKA_LABEL`) kullanır.
`NCRYPT_KEY_USAGE_PROPERTY`, açık nesnedeki role göre imza (`CKA_VERIFY`) ve/veya
şifre çözme (`CKA_ENCRYPT`) bildirir. `NCryptSignHash` ilk gerçek imzada PIN penceresi açabilir;
servis/sessiz kullanımda önce `NCRYPT_PIN_PROPERTY` ile login yapılmalıdır.

Kurulum, CNG/.NET örnekleri, sertifika ve SignTool akışı, kaldırma ve bekleyen
Windows kontrolleri [kullanım kılavuzunda](docs/usage.tr.md).

## Kapsam

- Mevcut RSA anahtarlarıyla PKCS#1 v1.5/PSS ve ECDSA anahtarlarıyla imzalama.
- Açık anahtar listeleme/dışa aktarma; Windows'ta açık anahtarla imza doğrulama.
- Token'daki DER sertifikayı okuma; eşleşen sertifikayı Windows CurrentUser\My
  deposuna KSP anahtarına bağlı olarak ekleme.
- CNG üzerinden token'da anahtar üretme (RSA 2048/3072/4096, P-256/384/521; tek rol:
  imza ya da RSA'da şifre çözme) ve anahtar silme. Üretilen anahtar 16 baytlık
  rastgele `CKA_ID`, verilen adla `CKA_LABEL` ve `CKA_SENSITIVE=TRUE` taşır.
- RSA-OAEP ile şifre çözme (SHA-256/384/512, MGF1 aynı özetle, etiketsiz) token'da
  yapılır; `NCryptEncrypt` yalnızca açık anahtarla (BCrypt) şifreler. İkisi de yalnızca
  şifre çözme rolündeki anahtarlarla çalışır.
- CNG üzerinden anahtar içe aktarma: şifrelenmemiş PKCS#8 (PFX içindeki anahtar),
  `BCRYPT_RSAFULLPRIVATE_BLOB` ve `BCRYPT_ECCPRIVATE_BLOB`. Anahtar `C_CreateObject` ile
  token'a yazılır: yeni 16 baytlık `CKA_ID`, `CKA_SENSITIVE=TRUE`, varsayılan olarak
  dışarı taşınamaz ve imza rolü.
- Güvenilir AES anahtar sarma anahtarı (KEK) ile anahtar taşıma: taşınabilir olarak
  üretilmiş anahtar token'da `CKM_AES_KEY_WRAP_PAD` ile sarılır ve başka bir token'da
  açılır. Açılan anahtar yeniden taşınamaz.
- Özel anahtarı düz metin olarak dışa aktarma, PKCS#1 v1.5 / dolgusuz RSA şifre
  çözme ve anahtar anlaşması desteklenmez. `CKA_ALWAYS_AUTHENTICATE` ve PIN-pad akışları desteklenmez.

[Uygulama adımları](IMPLEMENTATION_PLAN.md) · [Doğrulama sınırları](docs/compatibility.md)
