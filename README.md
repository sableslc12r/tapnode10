# tapnode10

DeployVera container image for a tap compute node (tap gateway + iroh edge in one container).

Env required: `PG_DSN`, `CLIENT_TOKEN_HEX`, `RESIN_A_HEX`, `RESIN_B_HEX`, `EDGE_KEY`, `IROH_HUB`, `IROH_EDGE_TOKEN`.
Tap listens on 127.0.0.1:19114 (reached through the iroh edge); the platform-facing port (`PORT`) is a live-check responder.
