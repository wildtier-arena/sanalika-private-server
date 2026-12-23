# Project state

Status note: this file is a project-state reference, not a recommendation; working and non-working behavior is stated plainly.

- **Recorded:** 2026-12-23
- **Repository:** `wildtier-arena/sanalika-private-server`
- **Branch:** `main`

Permission status: held by the project owner and not recorded in this repository.

## What this repo is and is not

This repository contains a Node.js web shell and server project for a Sanalika client build, plus a Render service configuration. The client reaches its canvas and loading screen on our server, but it does not load into the game world. This is not an official Sanalika service or a completed playable game.

Protocol and decryption work is paused by project decision from Ziad and the agent. This note records the stopping point; it is not a request to restart that work. In this documentation task, no protocol, key-derivation, decryption, or live-server experiments were performed. Existing protocol-related files and captured artifacts were not removed or edited.

The client files in `public/` are third-party materials. This repository does not claim ownership of them or affiliation with Sanalika.

## Client builds

The repository is pinned to this baseline:

| Item | Size | SHA-256 |
|---|---:|---|
| `public/Sanalika.wasm` | 10,708,045 bytes | `6b8271dc554c53ce7ed4bab632e33faf3edbdbb9d24139661a6ab698b42f19b8` |
| `public/Sanalika.js` | 165,208 bytes | `3b931b8dcd06745edd2bc6ebbd50ec657318da3f8f974545e5ec882e651ec307` |

These sizes and hashes were checked against the files on `main` while preparing this record.

Other client builds observed on the live site and kept only as reference snapshots:

| Observed build ID | WASM size | WASM SHA-256 prefix |
|---|---:|---|
| `5613317088` | 11,908,814 bytes | `6f68778e` |
| `7b043c69` | 11,909,656 bytes | `7ed25f3b` |

The live site changes its build more than once per day. Treat these IDs as observations, not as a stable current version or a replacement for the pinned baseline.

## Current behavior

**Working:**

- The client starts on our page and displays a canvas and loading screen.
- It opens all four expected WebSocket connections (4/4).
- It signs in as a guest and sends the enter request.

**Not working:**

- After the enter response, the client does not request the game data files: `ifile`, `vf`, or the locale file.
- It therefore remains on the loading screen and does not enter the game world.

This is the current recorded stopping point. No server test or live-site check was run as part of this documentation update.

## Investigation record

The earlier attempts below did not get the client to request `ifile`, `vf`, and locale after the enter response. They are a summary of recorded work, not a set of next steps.

| Area tried | Recorded result |
|---|---|
| Compare client builds | Compared the pinned build with the two live-site reference builds above. The client still did not progress to the game-file requests. |
| Embed / page parameters | Tried alternate embed and startup parameters, including guest-related settings and pointing the client at our host. No observed change in the stopping point. |
| COOP / COEP headers | Header variations did not resolve the missing data-file requests. |
| Boot and startup files | Startup/boot-file variations did not resolve the missing data-file requests. |
| `fileServer`, `webServer`, and `at` settings | Tried different host and related enter-response settings. The client still did not request `ifile`, `vf`, or locale. |
| Key derivation attempts | Every recorded attempt was negative; no derivation produced the missing file requests or a working world-entry flow. |

The exact per-variant values are intentionally not reproduced here. The protocol/decryption work is paused, and this summary must not be used to resume it.

## Deploy on Render from scratch

The source of the service configuration is the root `render.yaml` on `main`.

1. In Render, choose **New → Blueprint** and connect the GitHub repository `wildtier-arena/sanalika-private-server`.
2. Select branch `main` and the root-level `render.yaml`.
3. Review the configured web service: Node runtime, service name `sanalika-own-server`, Free plan, empty build command, start command `node web.js`, and health check path `/api/health`. Select a region; none is pinned in `render.yaml`.
4. Apply the Blueprint and follow the initial deploy in Render's Deploys view. If connected through Git and auto-deploy is enabled, subsequent commits to the selected branch can deploy automatically.

For a manual Web Service instead, select the same repository and `main` branch, choose Node, leave the build command empty, set `node web.js` as the start command, choose a plan, and set `/api/health` as the health check path.

## Run locally

Requirements: Node.js 18 or newer. There are no npm package dependencies.

```sh
git clone https://github.com/wildtier-arena/sanalika-private-server.git
cd sanalika-private-server
npm start
```

`npm start` runs `node web.js`, which starts the HTTP server and launches the game server process. The local HTTP port defaults to `8080`; the internal game port defaults to `9933`.

## Environment variables

No custom environment variable is required for the baseline deployment or local start. `defaults.json` provides project defaults when variables are not set.

| Variable | Use |
|---|---|
| `PORT` | HTTP listener port. Render supplies this. Locally it defaults to `8080`. |
| `GAME_PORT` | Internal TCP listener port for the child game process; defaults to `9933`. |
| `SANALIKA_PUBLIC_HOST` | Optional hostname override. If unset, the app uses Render's `RENDER_EXTERNAL_HOSTNAME` when available, with a Railway hostname fallback. |

Do not add guessed protocol or key values as environment variables. Protocol/decryption investigation is paused.

## Source references

- Render Web Services: https://render.com/docs/web-services
- Render Blueprint YAML reference: https://render.com/docs/blueprint-spec
- Render health checks: https://render.com/docs/health-checks
