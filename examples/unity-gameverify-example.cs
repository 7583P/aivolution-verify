// Drop-in isolated Unity GameVerify example (attach to a scene in an ISOLATED copy — do NOT run with -nographics!)
// Requires package: com.aivolution.gameverify (1.9.0)
//
// 1. Add AivolutionGameVerifyRecorder component to a persistent benchmark GameObject.
// 2. Call BeginSceneLoad("MainMenu") / EndSceneLoad("MainMenu") around SceneManager loads.
// 3. Call ExportTelemetryJson() after >= 300 GPU-rendered frames.
// 4. Verify telemetrySource == "RUNTIME_CAPTURED" and graphicsDeviceType != "Null".
// 5. Submit JSON artifact to POST /api/gameverify/runs or inspect with compareGameVerifyBuilds().
