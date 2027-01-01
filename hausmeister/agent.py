"""Hausmeister-App: verbindet ein Home Assistant über einen Cloudflare-Tunnel mit der Zentrale.

Anfragen unter /_hausmeister/ kommen von der Zentrale und brauchen den Schlüssel aus dem Code.
Alles andere geht unverändert an Home Assistant, das selbst nach der Anmeldung fragt.
"""
import asyncio
import base64
import hmac
import json
import logging
import os
import re
import sys
import tempfile
from pathlib import Path

import aiohttp
from aiohttp import web
from yarl import URL

log = logging.getLogger("hausmeister")
PREFIX = "/_hausmeister"
PORT = 8099  # nur innerhalb des App-Containers erreichbar
CHUNK = 1024 * 1024
MAX_UPLOAD = 8 * 1024 ** 3
UPLOAD_WAIT = 30  # länger wartet Cloudflare nicht zuverlässig, danach fragt die Zentrale nach
# Nur diese Pfade darf die Zentrale mit den Rechten der App aufrufen.
REST = re.compile(r"api/(config|states|services/[a-z0-9_]+/[a-z0-9_]+"
                  r"|config/config_entries/entry/[A-Za-z0-9_]+/reload)")
STATE = re.compile(r"api/states/[a-z0-9_]+\.[a-z0-9_]+")  # nur lesen: Stand eines laufenden Updates
DOWNLOAD = re.compile(r"api/backup/download/([A-Za-z0-9_-]+)")
# Befehle an den Supervisor lässt Home Assistant bei Apps nicht durch, die App stellt sie selbst.
SUPERVISOR = {"get": re.compile(r"/(addons|host/info|core/stats|resolution/info|network/info)"),
              "post": re.compile(r"/addons/[A-Za-z0-9_-]+/(restart|start)")}
UPLOAD = re.compile(r"upload/([a-f0-9]{16,64})(/done)?")
# Kopfzeilen, die nicht weitergereicht werden. Ohne X-Forwarded-For braucht
# Home Assistant keinen Eintrag für vertrauenswürdige Proxys.
DROP = {"host", "connection", "keep-alive", "transfer-encoding", "upgrade", "te", "trailer",
        "proxy-authorization", "proxy-connection", "forwarded", "x-real-ip", "true-client-ip"}


def parse_code(code):
    """Liefert (Tunnel-Token, Schlüssel). Leerzeichen und Umbrüche aus Messengern sind egal."""
    text = "".join(str(code).split())
    if not text.startswith("HM1."):
        raise ValueError("Der Code beginnt nicht mit HM1.")
    try:
        data = json.loads(base64.urlsafe_b64decode(text[4:] + "=" * (-len(text[4:]) % 4)))
        tunnel, key = data["t"], data["k"]
    except (ValueError, KeyError, TypeError) as err:
        raise ValueError("Der Code ist unvollständig") from err
    if not tunnel or len(str(key)) < 32:
        raise ValueError("Der Code ist unvollständig")
    return str(tunnel), str(key)


def forward_headers(headers, websocket=False):
    result = {}
    for name, value in headers.items():
        low = name.lower()
        if low in DROP or low.startswith(("cf-", "x-forwarded-")):
            continue
        if websocket and low.startswith("sec-websocket-"):
            continue
        result[name] = value
    return result


async def relay(source, target):
    async for msg in source:
        if msg.type == aiohttp.WSMsgType.TEXT:
            await target.send_str(msg.data)
        elif msg.type == aiohttp.WSMsgType.BINARY:
            await target.send_bytes(msg.data)


async def pipe(client, server, upward=None):
    """Reicht in beide Richtungen durch, bis eine Seite auflegt."""
    tasks = [asyncio.create_task(upward or relay(client, server)), asyncio.create_task(relay(server, client))]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await client.close()
        await server.close()


class Agent:
    def __init__(self, key, token, supervisor="http://supervisor", home="http://homeassistant:8123",
                 workdir=None):
        self.key = key
        self.token = token  # Zugang der App, verlässt den Container nie
        self.supervisor = supervisor
        self.home = home
        self.workdir = Path(workdir or tempfile.gettempdir())
        self.session = None
        self.restarting = None
        self.uploading = {}  # Kennung -> laufende Übergabe an den Supervisor

    @property
    def auth(self):
        return {"Authorization": f"Bearer {self.token}"}

    def matches(self, value):
        return hmac.compare_digest(str(value).encode(), self.key.encode())

    def build(self):
        app = web.Application()
        app.router.add_route("*", PREFIX + "/{tail:.*}", self.central)
        app.router.add_route("*", "/{tail:.*}", self.passthrough)
        app.cleanup_ctx.append(self._session)
        return app

    async def _session(self, app):
        self.session = aiohttp.ClientSession(
            auto_decompress=False, cookie_jar=aiohttp.DummyCookieJar(),
            timeout=aiohttp.ClientTimeout(total=None, sock_connect=20))
        yield
        await self.session.close()

    # ---------- Zentrale ----------
    async def central(self, request):
        tail = request.match_info["tail"]
        if tail == "api/websocket" and request.method == "GET":
            return await self.central_socket(request)
        if not self.matches(request.headers.get("Authorization", "").removeprefix("Bearer ")):
            raise web.HTTPUnauthorized
        if request.method == "POST" and tail == "restart":
            return await self.restart()
        if request.method == "GET" and (found := DOWNLOAD.fullmatch(tail)):
            url = f"{self.supervisor}/backups/{found[1]}/download"
            return await self.stream(request, url, self.auth)
        if request.method == "POST" and (found := UPLOAD.fullmatch(tail)):
            return await (self.finish_upload(found[1]) if found[2] else self.chunk(request, found[1]))
        if (request.method in ("GET", "POST") and REST.fullmatch(tail)) or (request.method == "GET" and STATE.fullmatch(tail)):
            headers = dict(self.auth)
            if request.content_type == "application/json":
                headers["Content-Type"] = "application/json"
            return await self.stream(request, f"{self.supervisor}/core/{tail}", headers)
        raise web.HTTPNotFound

    async def restart(self):
        """Notfall: Neustart über den Supervisor, auch wenn Home Assistant nicht mehr antwortet."""
        if not self.restarting or self.restarting.done():
            self.restarting = asyncio.create_task(self.restart_core())
        # Der Neustart dauert länger als Cloudflare wartet; nur sofortige Fehler werden gemeldet.
        done, _ = await asyncio.wait([self.restarting], timeout=30)
        if done and (error := self.restarting.result()):
            raise web.HTTPBadGateway(text=error)
        return web.json_response({"done": bool(done)})

    async def restart_core(self):
        try:
            async with self.session.post(f"{self.supervisor}/core/restart",
                                         headers={**self.auth, "Accept-Encoding": "identity"}) as resp:
                body = json.loads(await resp.read())
            if body.get("result") != "ok":
                return str(body.get("message") or f"HTTP {resp.status}")
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError, AttributeError) as err:
            return f"Supervisor nicht erreichbar ({type(err).__name__})"
        log.info("Home Assistant wurde neu gestartet")

    async def central_socket(self, request):
        client = web.WebSocketResponse(max_msg_size=0, heartbeat=30)
        await client.prepare(request)
        await client.send_json({"type": "auth_required"})
        try:
            hello = await client.receive_json(timeout=20)
            valid = hello.get("type") == "auth" and self.matches(hello.get("access_token", ""))
        except (TypeError, ValueError, AttributeError, asyncio.TimeoutError):
            valid = False
        if not valid:
            await client.send_json({"type": "auth_invalid"})
            await client.close()
            return client
        url = "ws" + self.supervisor[4:] + "/core/websocket"
        async with self.session.ws_connect(url, max_msg_size=0, headers=self.auth) as server:
            await server.receive_json(timeout=30)  # auth_required
            await server.send_json({"type": "auth", "access_token": self.token})
            answer = await server.receive_json(timeout=30)
            await client.send_json(answer)
            if answer.get("type") == "auth_ok":
                await pipe(client, server, self.commands(client, server))
        return client

    async def commands(self, client, server):
        async for msg in client:
            if msg.type != aiohttp.WSMsgType.TEXT:
                continue
            try:
                data = json.loads(msg.data)
                kind = data.get("type")
            except (ValueError, AttributeError):
                continue
            if kind == "supervisor/api":
                await client.send_json(await self.ask_supervisor(data))
            else:
                await server.send_str(msg.data)

    async def ask_supervisor(self, data):
        method, endpoint = str(data.get("method", "get")).lower(), str(data.get("endpoint", ""))
        answer = {"id": data.get("id"), "type": "result", "success": False}
        if method not in SUPERVISOR or not SUPERVISOR[method].fullmatch(endpoint):
            return {**answer, "error": {"message": "Nicht erlaubt"}}
        try:
            async with self.session.request(method, self.supervisor + endpoint, headers={**self.auth, "Accept-Encoding": "identity"},
                                            timeout=aiohttp.ClientTimeout(total=300)) as resp:
                body = json.loads(await resp.read())
            if body.get("result") != "ok":
                return {**answer, "error": {"message": str(body.get("message") or f"HTTP {resp.status}")}}
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError, AttributeError) as err:
            return {**answer, "error": {"message": f"Supervisor nicht erreichbar ({type(err).__name__})"}}
        return {**answer, "success": True, "result": body.get("data") or {}}

    async def chunk(self, request, upload):
        """Cloudflare begrenzt die Größe je Anfrage, deshalb kommt ein Backup in Stücken."""
        path = self.workdir / f"hm-{upload}.tar"
        offset = int(request.query.get("offset", "-1"))
        if offset == 0:
            for old in self.workdir.glob("hm-*.tar"):
                old.unlink(missing_ok=True)
        size = path.stat().st_size if path.exists() else 0
        if offset != size:
            raise web.HTTPConflict(text="Stücke passen nicht zusammen")
        with path.open("ab") as f:
            async for data in request.content.iter_chunked(CHUNK):
                size += len(data)
                if size > MAX_UPLOAD:
                    raise web.HTTPRequestEntityTooLarge(max_size=MAX_UPLOAD, actual_size=size)
                f.write(data)
        return web.json_response({"size": size})

    async def finish_upload(self, upload):
        """Übergibt die Datei dem Supervisor. Bei großen Backups dauert das länger als eine Anfrage."""
        task = self.uploading.get(upload)
        if not task:
            if not (self.workdir / f"hm-{upload}.tar").exists():
                raise web.HTTPNotFound(text="Nichts hochgeladen")
            task = self.uploading[upload] = asyncio.create_task(self.hand_over(upload))
        done, _ = await asyncio.wait([task], timeout=UPLOAD_WAIT)
        if not done:
            return web.json_response({"pending": True}, status=202)
        self.uploading.pop(upload, None)
        slug, error = task.result()
        if error:
            raise web.HTTPBadGateway(text=error)
        return web.json_response({"backup_id": slug}, status=201)

    async def hand_over(self, upload):
        path = self.workdir / f"hm-{upload}.tar"
        try:
            with path.open("rb") as f:
                form = aiohttp.FormData()
                form.add_field("file", f, filename=path.name, content_type="application/x-tar")
                async with self.session.post(f"{self.supervisor}/backups/new/upload",
                                             data=form, headers={**self.auth, "Accept-Encoding": "identity"}) as resp:
                    if resp.status != 200:
                        return None, f"Supervisor: HTTP {resp.status}"
                    return json.loads(await resp.read())["data"]["slug"], None
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError, KeyError, TypeError) as err:
            return None, f"Übergabe an den Supervisor gescheitert ({type(err).__name__})"
        finally:
            path.unlink(missing_ok=True)

    # ---------- Weiterleitung ----------
    async def passthrough(self, request):
        url = URL(self.home + request.raw_path, encoded=True)
        if request.headers.get("Upgrade", "").lower() == "websocket":
            client = web.WebSocketResponse(max_msg_size=0)
            await client.prepare(request)
            async with self.session.ws_connect(
                    url.with_scheme("wss" if url.scheme == "https" else "ws"), max_msg_size=0, ssl=False,
                    headers=forward_headers(request.headers, websocket=True)) as server:
                await pipe(client, server)
            return client
        return await self.stream(request, url, forward_headers(request.headers))

    async def stream(self, request, url, headers):
        data = request.content if request.body_exists else None
        try:
            # ssl=False: nur für das eigene Home Assistant im internen Netz mit eigenem Zertifikat
            async with self.session.request(request.method, url, headers=headers, data=data,
                                            allow_redirects=False, ssl=False) as upstream:
                response = web.StreamResponse(status=upstream.status)
                for name, value in upstream.headers.items():
                    if name.lower() not in DROP:
                        response.headers.add(name, value)
                await response.prepare(request)
                async for chunk in upstream.content.iter_chunked(CHUNK):
                    await response.write(chunk)
                await response.write_eof()
                return response
        except aiohttp.ClientConnectorError as err:
            raise web.HTTPBadGateway(text="Home Assistant ist gerade nicht erreichbar") from err


async def home_url(token):
    """Fragt, ob Home Assistant selbst mit Zertifikat läuft."""
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get("http://supervisor/core/info",
                                   headers={"Authorization": f"Bearer {token}"}) as resp:
                info = (await resp.json())["data"]
        return f"{'https' if info.get('ssl') else 'http'}://homeassistant:{int(info.get('port', 8123))}"
    except (aiohttp.ClientError, KeyError, TypeError, ValueError):
        return "http://homeassistant:8123"


async def enable_watchdog(token):
    """Die Familie soll keinen Schalter suchen müssen: nach einem Absturz neu starten lassen."""
    try:
        async with aiohttp.ClientSession() as session:
            async with session.post("http://supervisor/addons/self/options", json={"watchdog": True},
                                    headers={"Authorization": f"Bearer {token}"}) as resp:
                if resp.status != 200:
                    log.warning("Watchdog konnte nicht eingeschaltet werden (HTTP %s)", resp.status)
    except aiohttp.ClientError as err:
        log.warning("Watchdog konnte nicht eingeschaltet werden (%s)", type(err).__name__)


async def tunnel(token):
    env = {**os.environ, "TUNNEL_TOKEN": token}  # nicht als Argument, damit es nirgends auftaucht
    env.pop("SUPERVISOR_TOKEN", None)
    while True:
        process = await asyncio.create_subprocess_exec("cloudflared", "tunnel", "--no-autoupdate", "run", env=env)
        try:
            log.warning("Tunnel beendet (Code %s), neuer Versuch in 15 Sekunden", await process.wait())
        finally:
            if process.returncode is None:
                process.terminate()
                await process.wait()
        await asyncio.sleep(15)


async def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    options = json.loads(Path("/data/options.json").read_text(encoding="utf-8"))
    try:
        tunnel_token, key = parse_code(options.get("code", ""))
    except ValueError as err:
        log.error("%s. Bitte unter „Konfiguration“ den Code einfügen, speichern und neu starten.", err)
        sys.exit(1)
    token = os.environ["SUPERVISOR_TOKEN"]
    agent = Agent(key, token, home=await home_url(token))
    runner = web.AppRunner(agent.build(), access_log=None)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", PORT).start()
    await enable_watchdog(token)
    log.info("Hausmeister läuft")
    await tunnel(tunnel_token)


if __name__ == "__main__":
    asyncio.run(main())
