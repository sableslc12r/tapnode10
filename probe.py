"""DeployVera live-check responder (platform port). The real tap server listens on 127.0.0.1:19114 only."""
import os
from aiohttp import web

async def ok(request: web.Request) -> web.Response:
    return web.Response(text="ok\n")

app = web.Application()
app.router.add_route("*", "/", ok)
app.router.add_route("*", "/healthz", ok)
app.router.add_route("*", "/api/health", ok)

if __name__ == "__main__":
    web.run_app(app, host="0.0.0.0", port=int(os.environ.get("PORT", "19113")), print=None)
