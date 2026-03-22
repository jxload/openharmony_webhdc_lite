# WebHDC Lite

A minimal browser-side prototype for using HDC over WebUSB.

## Scope

- USB direct connection in browser (WebUSB)
- No-auth devices only (`hdcd` authentication disabled/bypassed)
- Minimal commands:
  - handshake
  - one-shot shell via `CMD_UNITY_EXECUTE`
  - output stream via `CMD_KERNEL_ECHO_RAW`

## Files

- `index.html`
- `styles.css`
- `app.js`

## Requirements

- Chrome or Edge with WebUSB support
- HTTPS origin or `http://localhost`
- OpenHarmony device in HDC USB mode
- Device should accept unauthenticated HDC session

## Run (PowerShell 7)

From this directory:

```powershell
pwsh -NoLogo -NoProfile -Command "Set-Location 'E:\CodeProjects\OpenHarmonyosProjects\hdc\developtools_hdc-master\webhdc-lite'; python -m http.server 8080"
```

Open:

- `http://localhost:8080`

## Usage

1. Click `Connect`.
2. Select your device in browser picker.
3. Wait for `handshake ok` in log.
4. Input command like `uname -a`, click `Run`.

## Notes

- If class-based filter cannot find your device, fill `VID/PID` and reconnect.
- This prototype intentionally does not implement RSA publickey/signature auth yet.
- This is not a full replacement for host `hdc`; it is a protocol proof-of-concept.
