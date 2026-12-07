# Rooted Android 11 AVD Setup (`SETUP_AVD.md`)

Configuration and version pinning for the Android 11 Virtual Device (`DiFo`) used for WhatsApp forensic acquisition.

## 1. Host & Android SDK Environment

| Component | Configuration | Pinned Value |
| :--- | :--- | :--- |
| Host OS | Windows 11 x64 (WHPX enabled) | `Windows 10.0.26200` (`WHPX usable`) |
| OpenJDK | JDK 17 LTS (`D:\Android\jdk-17`) | `OpenJDK 17.0.21.0.2+1-LTS` |
| SDK Platform-Tools (`adb`) | `D:\Android\Sdk\platform-tools` | `1.0.41` (`37.0.1-15733141`) |
| Android Emulator | `D:\Android\Sdk\emulator` | `37.2.13.0` (`build_id 16740729`) |
| SDK Build-Tools (`aapt`) | `build-tools;34.0.0` | `34.0.0` |
| System Image | `system-images;android-30;google_apis;x86_64` | API 30 (`google_apis`, rootable via `adb root`) |

> Use the **Google APIs** x86_64 system image (not *Google Play*), as production Google Play images disable `adb root`.

## 2. Target Application

| App | Package | Version | `versionCode` | APK SHA-256 | Backup Audit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| WhatsApp Messenger | `com.whatsapp` | `2.26.44.71` | `264407138` | `fdc09052adb72e97f42661dddd28d06ea19c3ca2a83b2967064a2169d4afef28` | `SystemBackupAgent` + `fullBackupContent` excludes `msgstore.db` |

## 3. Automated AVD Setup & Launch

1. Install Portable JDK 17, Android SDK, and create the `DiFo` AVD under `D:\Android`:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\cuong_extraction\setup_android_cli.ps1
   ```
2. Launch the AVD and verify root access:
   ```powershell
   D:\Android\Sdk\emulator\emulator.exe -avd DiFo -writable-system
   adb root
   adb shell id
   ```
3. Install WhatsApp APK (`com.whatsapp` v2.26.44.71) and run acquisition without force-stopping the app:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\cuong_extraction\extract_whatsapp.ps1
   ```
