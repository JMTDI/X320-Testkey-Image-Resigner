param([string]$AvbSigningKeyPath)
if ([string]::IsNullOrWhiteSpace($AvbSigningKeyPath)) {
    $AvbSigningKeyPath = Join-Path $PSScriptRoot '../tools/testkey_rsa4096.pem'
}
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { "$env:LOCALAPPDATA/Android/Sdk" }
$jdk = if ($env:JAVA_HOME) { $env:JAVA_HOME } else { 'C:/Program Files/Java/jdk-27' }
$env:JAVA_HOME = $jdk
$tools = Join-Path $sdk 'build-tools/36.0.0'
$android = Join-Path $sdk 'platforms/android-35/android.jar'
$build = Join-Path $PSScriptRoot 'build'
$classes = Join-Path $build 'classes'
$dex = Join-Path $build 'dex'
New-Item -ItemType Directory -Force -Path $classes, $dex | Out-Null
$assets = Join-Path $build 'assets'
New-Item -ItemType Directory -Force -Path $assets | Out-Null
$avbSigningKey = (Resolve-Path -LiteralPath $AvbSigningKeyPath).Path
$unsigned = Join-Path $build 'unsigned.apk'
if (Test-Path -LiteralPath $unsigned) { Remove-Item -LiteralPath $unsigned }
$openssl = 'C:/Program Files/Git/usr/bin/openssl.exe'
& $openssl pkcs8 -topk8 -nocrypt -in $avbSigningKey -outform DER -out "$assets/testkey_rsa4096.pk8"

& "$jdk/bin/javac.exe" --release 8 -classpath $android -d $classes "$PSScriptRoot/StockFirmware.java" "$PSScriptRoot/AvbPair.java" "$PSScriptRoot/MainActivity.java"
& "$jdk/bin/jar.exe" cf "$build/classes.jar" -C $classes .
& "$tools/d8.bat" --min-api 29 --lib $android --output $dex "$build/classes.jar"
& "$tools/aapt2.exe" link -I $android --manifest "$PSScriptRoot/AndroidManifest.xml" -o $unsigned
& "$jdk/bin/jar.exe" uf $unsigned -C $dex classes.dex -C $build assets/testkey_rsa4096.pk8
& "$tools/zipalign.exe" -f 4 $unsigned "$build/aligned.apk"

$key = Join-Path $build 'toast-machine-signing.p12'
$passwordFile = Join-Path $build 'toast-machine-signing-password.txt'
if (!(Test-Path -LiteralPath $key)) {
    [guid]::NewGuid().ToString('N') | Set-Content -LiteralPath $passwordFile -NoNewline
    & "$jdk/bin/keytool.exe" -genkeypair -keyalg RSA -keysize 2048 -validity 3650 -alias toast-machine -dname 'CN=Toast-Machine' -keystore $key -storepass:file $passwordFile
}
$apk = Join-Path $PSScriptRoot 'X320-Testkey-Image-Resigner.apk'
& "$tools/apksigner.bat" sign --ks $key --ks-key-alias toast-machine --ks-pass "file:$passwordFile" --out $apk "$build/aligned.apk"
& "$tools/apksigner.bat" verify --print-certs $apk
