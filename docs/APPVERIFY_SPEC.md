# AIVOLUTION AppVerify Specification (V1.2)

> **Created by:** `Matias Games DEV` · **Package:** `@aivolution-verify/appverify` (`1.7.1`) · **Public Route:** `/appverify` · **API:** `POST /api/appverify/analyze`

---

## 1. Supported Platforms (Initial Release)
- **Android `APK` & `AAB`:** ZIP magic header check (`504b0304`), APK Signature Scheme v2/v3 / Play signing check, `android:debuggable="true"` release blocker, `targetSdk >= 34` guidance, high-risk Android permission audit (`READ_SMS`, `SYSTEM_ALERT_WINDOW`, `REQUEST_INSTALL_PACKAGES`, `BIND_ACCESSIBILITY_SERVICE`, `MANAGE_EXTERNAL_STORAGE`, etc.).
- **Windows `EXE`:** PE `MZ` (`4d5a`) magic header validation, architecture metadata (`x64`/`arm64`/`x86`), Authenticode digital signature check.
- **PWA:** HTTPS enforcement, valid manifest, Service Worker registration.
- **.NET & Node.js:** Target runtime, lockfile presence, supply-chain lifecycle script scanner blocking `curl|bash`, encoded PowerShell, reverse shells & `eval(Buffer.from(...))`, SCA vulnerability counts, build & test integrity.

## 2. Strict Static vs. Dynamic Separation
- `STATIC_METADATA` mode explicitly marks dynamic runtime checks as `NOT_TESTED` and sets `untestedDevicesClaimed: false`.
- `LOCAL_DYNAMIC_RUNNER` mode records exact `testedEnvironments` (OS / emulator / arch) and **never asserts compatibility with untested devices**.
- Untrusted binaries are **never** inflated or executed on shared Cloudflare Workers (`$0` free tier, 10 visitor/day & 200 global/day quotas).
