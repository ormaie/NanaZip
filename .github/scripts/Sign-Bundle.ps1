#requires -Version 7.4
using namespace System.Security.Cryptography
using namespace System.Security.Cryptography.X509Certificates

param(
    [Parameter(Mandatory)][string] $Packages,
    [Parameter(Mandatory)][string] $OutputDirectory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function New-SigningCertificate {
    # NANAZIP_SIGNING_KEY holds a base64-encoded RSA PKCS#8 key, never a file in the build tree.
    # Fix the validity dates and derive the serial from the public key so the exact
    # same self-signed certificate is issued on every run, including manual rebuilds.
    Add-Type -TypeDefinition @'
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

public static class NanaZipSigner
{
    public static X509Certificate2 Create(byte[] key)
    {
        using var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(key, out int bytesRead);
        if (bytesRead != key.Length || rsa.KeySize < 3072)
            throw new CryptographicException("Invalid signing key.");

        var request = new CertificateRequest("CN=ormaie", rsa,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.3") }, true));

        byte[] serial = SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())[..16];
        serial[0] &= 0x7f;
        var start = new DateTimeOffset(2026, 12, 13, 0, 0, 0, TimeSpan.Zero);
        using var cert = request.Create(request.SubjectName,
            X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1),
            start, start.AddYears(5), serial);
        return cert.CopyWithPrivateKey(rsa);
    }
}
'@
    if (!$env:NANAZIP_SIGNING_KEY) { throw 'Set the NANAZIP_SIGNING_KEY Actions secret.' }
    $key = [Convert]::FromBase64String($env:NANAZIP_SIGNING_KEY)
    Remove-Item Env:NANAZIP_SIGNING_KEY
    try {
        return [NanaZipSigner]::Create($key)
    } finally {
        [Array]::Clear($key, 0, $key.Length)
    }
}

$bundles = @(Get-ChildItem -LiteralPath $Packages -Recurse -File -Filter '*.msixbundle' |
    Where-Object { $_.Name -match '^NanaZipPackage_\d+\.\d+\.\d+\.\d+_x64_arm64\.msixbundle$' })
if ($bundles.Count -ne 1) { throw "Expected one release bundle, found $($bundles.Count)." }
$archive = [IO.Compression.ZipFile]::OpenRead($bundles[0].FullName)
try {
    $reader = [IO.StreamReader]::new($archive.GetEntry('AppxMetadata/AppxBundleManifest.xml').Open())
    try { $identity = ([xml]$reader.ReadToEnd()).Bundle.Identity } finally { $reader.Dispose() }
    # Keep the original package family so existing installations can upgrade in place.
    if ($identity.Name -cne 'ormaie.NanaZipPreview' -or $identity.Publisher -cne 'CN=ormaie') {
        throw 'Unexpected package identity or publisher.'
    }
    if ($archive.GetEntry('AppxSignature.p7x')) { throw 'Input bundle already signed.' }
} finally {
    $archive.Dispose()
}

$kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
$tool = Get-ChildItem "$kits\10.*\x64\signtool.exe" -File |
    Sort-Object { [version]$_.Directory.Parent.Name } -Descending | Select-Object -First 1
if (!$tool) { throw 'Windows SDK SignTool was not found.' }
$null = New-Item -Path $OutputDirectory -ItemType Directory -Force
$bundle = Join-Path $OutputDirectory 'NanaZip.msixbundle'
$cer = Join-Path $OutputDirectory 'NanaZip.cer'
Copy-Item -LiteralPath $bundles[0].FullName -Destination $bundle

$cert = New-SigningCertificate
try {
    if ($cert.NotAfter -le (Get-Date)) { throw 'Renew the signing certificate before signing.' }
    # SignTool needs a persisted Windows key. Transfer it to this disposable
    # runner's personal store in memory and remove it before uploading anything.
    $pfx = $cert.Export([X509ContentType]::Pfx, '')
    try {
        $signer = [X509Certificate2]::new($pfx, '', [X509KeyStorageFlags]::PersistKeySet)
    } finally {
        [Array]::Clear($pfx, 0, $pfx.Length)
    }
    $store = [X509Store]::new('My', 'CurrentUser')
    try {
        $store.Open([OpenFlags]::ReadWrite)
        $store.Add($signer)
        & $tool.FullName sign /fd SHA256 /s My /sha1 $signer.Thumbprint $bundle
        if ($LASTEXITCODE -ne 0) { throw 'SignTool failed to sign the MSIX bundle.' }
    } finally {
        $store.Dispose()
        $signer.Dispose()
        Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey -Force
    }

    # Read the signer from the bundle without trusting a new root on the runner.
    $archive = [IO.Compression.ZipFile]::OpenRead($bundle)
    try {
        $reader = [IO.BinaryReader]::new($archive.GetEntry('AppxSignature.p7x').Open())
        try {
            if ($reader.ReadUInt32() -ne 0x58434b50) { throw 'Invalid MSIX signature header.' }
            $cms = [System.Security.Cryptography.Pkcs.SignedCms]::new()
            $cms.Decode($reader.ReadBytes(1MB))
            if ($cms.SignerInfos.Count -ne 1 -or $cms.SignerInfos[0].Certificate.Thumbprint -ne $cert.Thumbprint) {
                throw 'The MSIX signer does not match the certificate.'
            }
        } finally { $reader.Dispose() }
    } finally { $archive.Dispose() }
    [IO.File]::WriteAllBytes($cer, $cert.RawData)
    @(
        "### NanaZip $($identity.Version)"
        "Download **NanaZip-Signed**. For the first install, verify the certificate SHA-256 below."
        "Import NanaZip.cer into **Local Computer > Trusted People** and open NanaZip.msixbundle."
        ""
        "Certificate SHA-256: $((Get-FileHash -LiteralPath $cer).Hash)"
        ""
        "Bundle SHA-256: $((Get-FileHash -LiteralPath $bundle).Hash)"
    ) | Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY
} finally {
    $cert.Dispose()
}
