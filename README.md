# Sanalika private server

## What this repo is and is not

This is a Node.js web shell and server project for a Sanalika client build, with a Render deployment configuration. The checked-in client currently reaches its loading screen on this server, but it does not finish loading into the game world. This is not an official Sanalika service or a completed, playable game.

The protocol and decryption investigation is paused by project decision. This documentation update does not resume that work. Existing protocol-related source files and captured files are left in place and unchanged.

The client files under `public/` are third-party game materials. This repository does not claim ownership of them or affiliation with Sanalika.

## Current status

The client starts on our page and displays its canvas and loading screen. It opens all four expected WebSocket connections, signs in as a guest, and sends the enter request. After the server's enter response, the client does not request the game data files (`ifile`, `vf`, or locale), so it remains on the loading screen. No full world-entry flow is working yet.

The current baseline build and the recorded live-site reference builds, the investigation summary, and the pause boundary are documented in [STATE.md](STATE.md).

## Run locally

Requirements: Node.js 18 or newer. The project has no npm package dependencies.

```sh
npm start
```

Equivalent command:

```sh
node web.js
```

`web.js` starts the HTTP server and the game server process. Locally, the HTTP port defaults to `8080` and the internal game port defaults to `9933`. You can override them with `PORT` and `GAME_PORT` respectively. No environment variable is required for a basic local start; `defaults.json` supplies the project's runtime defaults.

The main page is served at `/play`; `/api/health` is the configured health-check endpoint.

## Deploy from scratch on Render

This repository includes a root-level `render.yaml`. The easiest setup is to create a Render Blueprint from this GitHub repository and let Render read that file:

1. In Render, choose **New → Blueprint** and connect the GitHub repository `wildtier-arena/sanalika-private-server`.
2. Select the repository's `main` branch and the root `render.yaml`.
3. Review the service before applying it. The file configures one Node web service named `sanalika-own-server`, the Free plan, no build command, `node web.js` as the start command, and `/api/health` as the health check. Choose a region in Render; the file does not pin one.
4. Apply the Blueprint and follow the first deploy in Render's Deploys view. A Git-connected service can deploy later commits from its selected branch when auto-deploy is enabled.

If creating a Web Service manually instead, connect the same repository and `main` branch, select Node, leave the build command empty, set the start command to `node web.js`, choose the intended plan, and set the health check path to `/api/health`.

### Environment variables

No custom environment variable is required for the baseline deployment. Render supplies `PORT`; the app uses it to bind its HTTP server. `defaults.json` supplies the other project defaults when an environment variable is unset.

Optional local overrides:

| Variable | Default / use |
|---|---|
| `PORT` | `8080` locally. Render supplies its own value. |
| `GAME_PORT` | `9933`, the internal TCP port for the child game-server process. |
| `SANALIKA_PUBLIC_HOST` | Optional public hostname override. If unset, the app derives it from Render's `RENDER_EXTERNAL_HOSTNAME` (or the supported Railway hostname fallback). |

Do not add guessed protocol or key values to Render's environment settings. The protocol/decryption work is paused.

## Render references

- [Render Web Services](https://render.com/docs/web-services)
- [Render Blueprint YAML reference](https://render.com/docs/blueprint-spec)
- [Render health checks](https://render.com/docs/health-checks)
