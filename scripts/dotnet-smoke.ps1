param([Parameter(Mandatory)][string] $KeyId)
$ErrorActionPreference = 'Stop'
$key = $null
$signer = $null
try {
    $provider = [System.Security.Cryptography.CngProvider]::new('PKCS11 CNG Bridge')
    $key = [System.Security.Cryptography.CngKey]::Open($KeyId, $provider, [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey)
    $data = [System.Text.Encoding]::UTF8.GetBytes('PKCS11 CNG Bridge .NET acceptance')
    if ($key.AlgorithmGroup.Algorithm -eq 'RSA') {
        $signer = [System.Security.Cryptography.RSACng]::new($key)
        $signature = $signer.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $valid = $signer.VerifyData($data, $signature, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    } elseif ($key.AlgorithmGroup.Algorithm -eq 'ECDSA') {
        $signer = [System.Security.Cryptography.ECDsaCng]::new($key)
        $signature = $signer.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
        $valid = $signer.VerifyData($data, $signature, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    } else { throw 'Unsupported key algorithm.' }
    if (-not $valid) { throw 'Signature verification failed.' }
    Write-Host 'CNG/.NET signing and verification passed.'
} finally {
    if ($signer) { $signer.Dispose() }
    if ($key) { $key.Dispose() }
}
