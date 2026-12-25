# Örnek uygulama: `bridge-demo.exe`

Köprünün sıradan bir Windows uygulaması tarafından nasıl kullanıldığını gösteren küçük,
pencereli bir program.

Uygulama PKCS#11'i bilmez. PKCS#11 başlığını ya da köprünün kütüphanesini kullanmaz,
yalnızca Windows CNG'yi (NCrypt/BCrypt) çağırır. Anahtar üretme ve imza istekleri
`PKCS11 CNG Bridge` sağlayıcısı üzerinden token'a gider. Özel anahtar token'dan çıkmaz.

## Neler yapılabiliyor

| İşlem | Kullanılan CNG çağrıları |
|---|---|
| Token'daki anahtarları listeleme | `NCryptOpenStorageProvider`, `NCryptEnumKeys`, `NCryptOpenKey`, `NCryptGetProperty` |
| Yeni imza anahtarı üretme (RSA 2048/3072/4096, ECDSA P-256/384/521) | `NCryptCreatePersistedKey`, `NCryptSetProperty` (Length, Key Usage), `NCryptFinalizeKey` |
| Dosya imzalama (SHA-256/384/512) | `BCryptHash`, `NCryptOpenKey`, `NCryptSignHash` |
| İmzanın kontrolü | `NCryptExportKey` (yalnızca açık anahtar), `BCryptImportKeyPair`, `BCryptVerifySignature` |

İmzalama sırasında:

- Özet bilgisayarda hesaplanır, token'a yalnızca özet gider.
- RSA anahtarlarında PKCS#1 v1.5, ECDSA anahtarlarında ham ECDSA imzası kullanılır.
- İmza, dosyanın yanına `<dosya>.sig` adıyla ham bayt olarak kaydedilir.
- Ardından imza, dışa aktarılan açık anahtarla BCrypt üzerinden, token kullanılmadan
  doğrulanır.

Penceredeki **İşlem kaydı** yapılan her CNG çağrısını ve sonucunu gösterir.

**Anahtar adları:**
- Köprü, anahtarları listelerken her birine kalıcı bir CNG adı verir. Bu ad, anahtarın
  token'daki kimliğidir (hex).
- Üretirken yazdığınız ad (ör. `demo-rsa`) token'a etiket olarak kaydedilir. Anahtar bu
  adla da açılabilir, ama CNG listesinde görünmez.
- Uygulama, o oturumda ürettiği anahtarların verilen adlarını kendisi hatırlar ve
  **Verilen ad** sütununda gösterir. Uygulama kapatılıp açılınca bu sütun boş görünür.

## Çalıştırma

1. Köprüyü kurun (yönetici PowerShell). Ayrıntılar `docs/usage.tr.md` içinde:
   ```powershell
   .\scripts\install.ps1 -ModulePath C:\SoftHSM2\lib\softhsm2-x64.dll -TokenLabel bridge-test
   ```
2. SoftHSM kullanılıyorsa, uygulamayı başlatacağınız pencerede yapılandırma dosyasını
   gösterin:
   ```powershell
   $env:SOFTHSM2_CONF = 'C:\SoftHSM2\etc\softhsm2.conf'
   .\build\bridge-demo.exe
   ```

PIN gerektiğinde köprünün PIN penceresi açılır. PIN'i parola alanına yazın, kullanıcı
adı alanı dikkate alınmaz. Uygulama PIN'i hiç görmez ve saklamaz.

## Gösterim adımları

1. Açılışta liste token'daki anahtarları gösterir.
2. "Ad" alanına `demo-rsa` yazın, tür olarak **RSA 2048** seçin ve **Üret**'e basın. PIN
   girilince anahtar token'da üretilir ve listede görünür. **Verilen ad** sütununda
   `demo-rsa`, **Anahtar adı (CNG)** sütununda kalıcı hex adı yazar.
3. Aynı işlemi `demo-ec` adı ve **ECDSA P-256** ile yapın.
4. Aynı adla tekrar üretmeyi deneyin. Kayıtta "Bu adla bir anahtar zaten var" görünür.
5. **Dosya seç…** ile bir dosya seçin, listeden bir anahtar seçin ve **İmzala**'ya basın.
   `<dosya>.sig` oluşur ve kayıtta "imza açık anahtarla doğrulandı" yazar.
6. Anahtarların gerçekten token'da olduğunu, CNG'den bağımsız olarak, PKCS#11 tarafından
   görebilirsiniz:
   ```powershell
   .\build\bridge-cli.exe list C:\SoftHSM2\lib\softhsm2-x64.dll bridge-test
   ```

Uygulamada silme düğmesi yoktur. Gösterimde üretilen anahtarlar token'da kalır.
