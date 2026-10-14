# Frontend: ZK Identity demo app

A React + Vite app with three tabs: Prover, Verifier and Authority. It is packaged for Android and iOS with Capacitor.

- **Prover:** generates proofs **on the device** using the Rust crypto core compiled to WebAssembly (`../crates/zk-wasm`). Attribute values and the device key never leave the device.
- **Authority and online Verifier:** run on `zk-server` (`../crates/zk-server`).

For the full system, setup and run modes, see the [root README](../README.md).

## Scripts

| Command | Does |
|---|---|
| `npm run dev` | Rebuild wasm, start the dev server on :5173 (forwards `/api` to `zk-server`) |
| `npm run dev:lan` | Same, over HTTPS on your LAN, so phones get camera access for QR scanning |
| `npm run build` | Rebuild wasm, type-check, production build into `dist/` |
| `npm run lint` | oxlint |
| `npm run android:emulator` | Boot an emulator if no device is connected, build the APK, install it, forward port 8080, launch |
| `npm run cap:android` / `cap:ios` | Build and open the native project in Android Studio / Xcode |

`npm run build:wasm` regenerates `src/wasm/` from `../crates/zk-wasm`. It runs automatically before `dev` and `build`, and its output is not committed.

## Layout

| Path | What it is |
|---|---|
| `src/api.ts` | HTTP client for `zk-server` |
| `src/wasmClient.ts` | Loader for the wasm crypto core |
| `src/state/DemoContext.tsx` | Loads wasm and the Authority's public parameters |
| `src/components/ProverPanel.tsx` | Device key, enrolment, status sync, proof generation |
| `src/components/VerifierPanel.tsx` | Online/offline verification |
| `src/components/AuthorityPanel.tsx` | Revocation |
| `src/components/QrDisplay.tsx`, `QrScanner.tsx` | QR transport: animated QR display and camera scanner |
| `src/index.css`, `src/App.css` | Neo-brutalist theme: tokens, light/dark, components |
| `android/`, `ios/` | Capacitor native shells (camera permission, network security config) |

## Configuration

Set `VITE_API_URL` when the backend isn't on the same origin, for example in app builds (see `.env.example`). Set `ZK_SERVER_URL` to change where the dev server forwards `/api` requests.
