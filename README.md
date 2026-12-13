# X320 Testkey Image Resigner

Android application ID: `com.toastmachine.x320testkeyimageresigner`.

The app accepts a Magisk-modified X320 build-900 boot image, validates and resigns its AVB metadata, saves stock backups, then writes the boot and vbmeta partitions for the active slot. It requires root access. A failed or interrupted write can leave the phone unable to boot.

## Build

Use PowerShell, a JDK, Android SDK platform 35, and build tools 36.0.0. Provide the AOSP RSA-4096 test private key locally. The key is required to build the app and is embedded in the resulting APK. Keep it and the APK out of source control.

```powershell
./build.ps1 -AvbSigningKeyPath C:\path\to\testkey_rsa4096.pem
```

If no path is passed, the script looks for `../tools/testkey_rsa4096.pem`.
