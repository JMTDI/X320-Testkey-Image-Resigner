# X320 Testkey Image Resigner

Android application ID: `com.toastmachine.x320testkeyimageresigner`.

The app accepts a Magisk-modified X320 build-900 boot image, validates and resigns its AVB metadata, saves stock backups, then writes the boot and vbmeta partitions for the active slot. It requires root access. A failed or interrupted write can leave the phone unable to boot.

## Build

Use a JDK, Android SDK platform 35 (or 34), and build tools 36.0.0. Provide the AOSP RSA-4096 test private key locally. The key is required to build the app and is embedded in the resulting APK. Keep it and the APK out of source control.

On Windows, use PowerShell:

```powershell
./build.ps1 -AvbSigningKeyPath C:\path\to\testkey_rsa4096.pem
```

On Linux or macOS, use `build.sh`:

```sh
./build.sh /path/to/testkey_rsa4096.pem
```

If no path is passed, either script looks for `../tools/testkey_rsa4096.pem`. `build.sh` reads the SDK location from `$ANDROID_HOME`/`$ANDROID_SDK_ROOT` (defaulting to `$HOME/Android/Sdk`) and can be pointed at a different SDK platform or build-tools version via the `ANDROID_PLATFORM`/`ANDROID_BUILD_TOOLS` environment variables.

## Automatic GitHub releases

Every push to `main` builds a signed APK and publishes a full GitHub release tagged `v1.0.<run number>`. The APK's `versionName` and `versionCode` advance with each run so later releases can update earlier installs.

The repository stores the Toast-Machine APK signing keystore and its password as Actions secrets named `APK_SIGNING_KEYSTORE_BASE64` and `APK_SIGNING_KEY_PASSWORD`. The workflow downloads the public AOSP AVB test key at build time and verifies its SHA-256; neither key is committed as a source file. The APK itself embeds the AOSP test key because it needs it to resign AVB metadata.
