# AIVOLUTION GameVerify Advanced Specification (V1.2)

> **Created by:** `Matias Games DEV` · **Engine Package:** `@aivolution-verify/poi` (`packages/poi/src/gameVerify.ts`)  
> **Supported Engines & Platforms:** Unity, Godot, Unreal Engine, WebGL / HTML5 Web Games · Windows (`windows-x64`), Android (`android-arm64`), Linux, macOS, Web

---

## 1. Deterministic Telemetry & Hardware Integrity

GameVerify V1.2 evaluates:
- **Frame Performance:** `fpsAvg`, `fpsOnePercentLow`, `fpsZeroPointOnePercentLow`, `frameTimeMsAvg`, `frameTimeMsP99`
- **V1.2 Extended Stuttering & Resource Telemetry:** `stutteringEventsCount` (`> 10` fails gate), `stutterRatioPct` (`> 5%` fails gate), `cpuUsagePct` (`[0, 100]`), `gpuUsagePct` (`[0, 100]`), `sceneLoadTimeMs` (`> 15,000ms` warning), `memoryMbPeak`
- **Stability & Gameplay Correctness:** `crashCount`, `runtimeErrorsCount`, Unity EditMode/PlayMode XML (zero concealed skipped tests), physics drift/tunneling, AI bot completion/stuck detection, save/load persistence, and binary SHA-256 integrity (`EXE`, `AAB`, `APK`).

## 2. Strict Anti-False-Comparison & Security Rules
- **Hardware Compatibility Guard:** Refuses to compare builds across different CPU, GPU, OS, resolution, graphics preset, or scene (`environmentCompatible: false` -> blocked fail-closed).
- **Zero Untrusted Cloud Binary Execution:** Game executables (`EXE`/`APK`/`AAB`) are **never** executed on shared cloud infrastructure; local authorized test runners execute gameplay/benchmarks on the studio's own hardware and submit verifiable evidence.
