# Resilient Tunnel

Resilient Tunnel exposes a local web server or static folder through a public relay over a persistent outbound WebSocket. When a connection drops, the agent reconnects and reclaims the same subdomain and public URL. A local inspector captures requests, replays them, publishes a folder and helps open the site on a phone.

## How it flows

1. `cmd/server` accepts public requests and agent WebSocket connections at `/ws/tunnel`.
2. `cmd/agent` connects to a relay endpoint and sends a `REGISTER` frame with a subdomain, optional session token and zero trust settings. The hub creates or recovers the session and returns the public URL.
3. A public request to `/t/{subdomain}/...` passes the zero trust check. The hub forwards it to the agent as an `HTTP_REQ` frame. The agent routes the path to a local URL or static directory, records the exchange in the inspector and returns `HTTP_RESP`.
4. Server and agent exchange `PING` and `PONG` frames. Missed pings move a session into a grace period. The agent reconnects with exponential backoff and jitter, then presents its token to recover the session.
5. The inspector on `localhost:4040` lists captured requests, replays them and serves files from the published folder. It can also start a Cloudflare quick tunnel for access outside the local network.

## Architecture

The relay and agent are Go 1.23 programs. `pkg/protocol` defines the frame envelope and payload types. `pkg/tunnel` holds the server hub, session state, agent reconnect loop and HTTP response correlation. `pkg/routing` maps path prefixes to local URLs or directories. `pkg/inspector` stores captured traffic and serves the dashboard in `pkg/inspector/dashboard.html`. `pkg/auth` checks basic auth and tunnel keys with constant time comparison. `pkg/e2ee` provides AES-256-GCM encryption for end to end mode.

The relay depends on `gorilla/websocket` and `google/uuid`. `cmd/demo` starts two sample local services for testing. `published_site/index.html` is a small static site the agent can serve with `-dir`.

## Run it

Build the binaries into `bin/`, then start the relay and an agent:

```powershell
go build -o bin/server.exe ./cmd/server
go build -o bin/agent.exe ./cmd/agent
go build -o bin/demo.exe ./cmd/demo
.\bin\server.exe
.\bin\agent.exe -to http://localhost:3000 -subdomain myapp -ui :4040
```

The helper scripts `start.ps1`, `run_tunnel.ps1` and `stop.ps1` expect those binaries in `bin/`. Compiled binaries are not tracked in git.

## Checks

Run the Go test suite:

```powershell
go test ./...
```

Tests cover protocol encoding, zero trust checks, AES-GCM round trips, route matching and a full tunnel round trip with reconnection, uploads and request inspection.
