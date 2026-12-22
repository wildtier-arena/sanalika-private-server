# Sanalika own server (private build)

Node server + web layer that serves the Sanalika h5 client from our own origin and answers its
protocol from our own implementation. No dependencies beyond Node's standard library.

    node web.js          # web + WebSocket proxy + game server (child)
    PORT=8080            # web port (Render sets it)
    GAME_PORT=9933       # internal game server port

Endpoints: /play (client), /api/health, /gamelog, /reqs, /clientlog, /WebServices/websocket (proxy)

Environment (see NOTES in the private copy for the full list): SANALIKA_BUILD, SANALIKA_ENTER_REPLY,
EANEW_VARIANT, EANEW_BURST, SANALIKA_PUBLIC_HOST, SANALIKA_PACKET_KEY.
