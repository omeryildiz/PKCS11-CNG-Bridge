# PKCS11-CNG-Bridge

[English version](README.md)

PKCS#11 uyumlu HSM, akıllı kart ve token’ları Windows CNG uygulamalarına
bağlamayı amaçlayan, üreticiden bağımsız bir köprü projesidir.

> Durum: erken geliştirme. Taşınabilir algoritma kayıt defteri, hata eşleme,
> güvenli modül yolu doğrulaması ve Linux birim kontrolleri hazırdır. Resmi
> Microsoft CPDK KSP ABI’si, Windows kaydı, token oturumları, imzalama,
> sertifika entegrasyonu ve Windows birlikte çalışabilirliği henüz doğrulanmadı.

## Mimari

```text
Windows uygulaması -> NCrypt -> PKCS11KSP.dll -> tipli algoritma kayıt defteri
                                             -> PKCS#11 modülü -> token/HSM
```

Üretici modülü işlem içinde çalışan güvenilir native koddur. Özel anahtar
işlemleri token içinde kalmalıdır; yazılım geri dönüşü yoktur ve PIN’ler
kalıcı olarak saklanmaz.

## Derleme ve test

Gereksinimler: CMake 3.23+, Ninja ve C++17 derleyicisi.

```sh
cmake --preset default
cmake --build --preset default
ctest --preset default
```

Windows KSP derlemesi ayrıca Windows SDK ve yetkili CPDK başlıklarını gerektirir.
Resmi ABI tanımları kullanılacak, kısıtlı CPDK başlıkları depoya eklenmeyecektir.

Mevcut kapsam ve doğrulama sınırları için [uygulama planına](IMPLEMENTATION_PLAN.md),
[mimari belgesine](docs/architecture.md) ve [uyumluluk belgesine](docs/compatibility.md)
bakın.

