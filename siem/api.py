from http import HTTPStatus
from pathlib import Path
from urllib.parse import parse_qs
from wsgiref.simple_server import make_server, WSGIServer, WSGIRequestHandler
from socketserver import ThreadingMixIn
import json
import mimetypes
import re
import traceback
from .events import decode_log
from .windows_collector import CollectorError, CollectorPermissionError

MAX_REQUEST = 30*1024*1024


class API:
    def __init__(self, service):
        self.service = service
        self.web = service.root/"web"

    def json_result(self, data, status=200):
        return status, "application/json; charset=utf-8", json.dumps(data, ensure_ascii=False).encode("utf-8"), []

    def dispatch(self, method, path, query, body):
        s = self.service
        if method == "GET":
            static = {"/":"index.html","/app.css":"app.css","/app.js":"app.js"}
            if path in static:
                file = self.web/static[path]
                content_type = mimetypes.guess_type(file.name)[0] or "text/plain"
                return 200, content_type+"; charset=utf-8", file.read_bytes(), []
            if path == "/api/stats":
                return self.json_result(s.stats())
            if path in ("/api/events","/api/alerts"):
                return self.json_result(s.listing(path.rsplit("/",1)[1],query))
            if path == "/api/rules":
                return self.json_result(s.rules())
            if path == "/api/model":
                return self.json_result(s.training_info())
            match = re.fullmatch(r"/api/windows/export/([^/]+)", path)
            if match:
                name = match[1]
                payload = s.collected_export(name)
                if payload is None:
                    return self.json_result({"error":"Файл экспорта не найден"},404)
                return 200, "application/json; charset=utf-8", payload, [
                    ("Content-Disposition", f'attachment; filename="{name}"')]
            m = re.fullmatch(r"/api/alerts/(\d+)(/export)?",path)
            if m:
                data = s.alert(int(m[1]))
                if data is None:
                    return self.json_result({"error":"Оповещение не найдено"},404)
                status, mime, payload, headers = self.json_result(data)
                if m[2]:
                    headers.append(("Content-Disposition",f'attachment; filename="alert-{m[1]}.json"'))
                return status,mime,payload,headers
        elif method in ("POST","PUT"):
            data = json.loads(body.decode("utf-8")) if body else {}
            if path == "/api/rules" and method == "PUT":
                return self.json_result(s.set_rules(data))
            if not isinstance(data,dict):
                raise ValueError("Тело запроса должно быть объектом")
            if path == "/api/import" and method == "POST":
                return self.json_result(s.import_text(data.get("text",""),data.get("format","auto"),data.get("year")))
            if path == "/api/windows/collect" and method == "POST":
                return self.json_result(s.collect_windows(data.get("channel","Security"), data.get("limit",500)))
            if path == "/api/demo" and method == "POST":
                return self.json_result(s.load_demo())
            if path == "/api/correlate" and method == "POST":
                return self.json_result(s.recalculate())
        return self.json_result({"error":"Ресурс не найден"},404)

    def __call__(self, environ, start_response):
        try:
            method = environ.get("REQUEST_METHOD","GET")
            path = environ.get("PATH_INFO","/")
            host = environ.get("HTTP_HOST","")
            if host and host.split(":")[0] not in ("localhost","127.0.0.1"):
                result = self.json_result({"error":"Разрешён только локальный доступ"},403)
            elif method in ("POST","PUT") and environ.get("HTTP_ORIGIN") not in (None,"",f"http://{host}"):
                result = self.json_result({"error":"Недопустимый источник запроса"},403)
            else:
                length = int(environ.get("CONTENT_LENGTH") or 0)
                if not 0 <= length <= MAX_REQUEST:
                    result = self.json_result({"error":"Размер запроса превышает 30 МБ"},413)
                else:
                    body = environ["wsgi.input"].read(length) if length else b""
                    query = {k:v[-1] for k,v in parse_qs(environ.get("QUERY_STRING","")).items()}
                    result = self.dispatch(method,path,query,body)
        except CollectorPermissionError as e:
            result = self.json_result({"error":str(e)},403)
        except CollectorError as e:
            result = self.json_result({"error":str(e)},422)
        except (ValueError, TypeError, KeyError, UnicodeError) as e:
            result = self.json_result({"error":str(e)},400)
        except Exception:
            traceback.print_exc()
            result = self.json_result({"error":"Внутренняя ошибка сервера; подробности в консоли"},500)
        status,mime,payload,headers = result
        start_response(f"{status} {HTTPStatus(status).phrase}",[
            ("Content-Type",mime),("Content-Length",str(len(payload))),("Cache-Control","no-store"),
            ("X-Content-Type-Options","nosniff"),("X-Frame-Options","DENY"),
            ("Content-Security-Policy","default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"),
            *headers])
        return [payload]


def create_app(service):
    api = API(service)
    try:
        from flask import Flask, Response, request
    except ImportError:
        return api, "WSGI (стандартная библиотека)"
    app = Flask(__name__, static_folder=None)
    @app.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT"])
    @app.route("/<path:path>", methods=["GET", "POST", "PUT"])
    def route(path):
        return Response.from_app(api, request.environ)
    return app, "Flask"


class ThreadedServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


def serve(service, port, open_browser=False):
    app, backend = create_app(service)
    with make_server("127.0.0.1", port, app, server_class=ThreadedServer) as server:
        print(f"SIEM Lab | {backend} | http://127.0.0.1:{server.server_port}",flush=True)
        if open_browser:
            import webbrowser
            from threading import Timer
            timer = Timer(.5, webbrowser.open, args=(f"http://127.0.0.1:{server.server_port}",))
            timer.daemon = True
            timer.start()
        server.serve_forever()
