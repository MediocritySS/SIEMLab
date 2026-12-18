from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from contextlib import closing
import json
import re
import time
import uuid
import torch
from .events import parse_logs, EVENT_TYPES
from .model import load_model, windows, predict
from .rules import validate_rules, detect
from .storage import connect, insert_events, read_events, sync_alerts, alert_detail, row_event, upgrade_windows_events
from .windows_collector import collect_windows_log, validate_request

ROOT = Path(__file__).resolve().parent.parent


def sessions(events, gap):
    current = []
    for e in events:
        if current and ((datetime.fromisoformat(e.timestamp)-datetime.fromisoformat(current[-1].timestamp))
                        .total_seconds() > gap or e.attributes.get("platform") != current[-1].attributes.get("platform")):
            yield current
            current = []
        current.append(e)
    if current:
        yield current


def neural_alerts(model, events, config):
    for session in sessions(events, config["session_gap_seconds"]):
        ws = list(windows(session, config["window_size"], config["window_step"]))
        active = None
        for w, (prob, weights) in zip(ws, predict(model, ws, config["window_size"])):
            if prob < config["warning_threshold"]:
                if active:
                    yield active
                    active = None
                continue
            evidence = [e.id for e in w]
            if active and not set(evidence).intersection(active["event_ids"]):
                yield active
                active = None
            if active is None:
                active = dict(detector="neural", rule_id="BILSTM_ATTENTION", title="Нейросетевая аномалия",
                              description="BiLSTM: вероятность аномального окна. Вес внимания — ориентир, а не доказательство причинности.",
                              severity="medium", source=w[0].source, start=w[0].timestamp,
                              end=w[-1].timestamp, probability=prob, event_ids=evidence,
                              attention=dict(zip(evidence, weights)), windows_count=1)
            else:
                active["windows_count"] += 1
                active["end"] = w[-1].timestamp
                active["event_ids"] = list(dict.fromkeys(active["event_ids"]+evidence))
                if prob > active["probability"]:
                    active["probability"] = prob
                    active["attention"] = dict(zip(evidence, weights))
            if active["probability"] >= config["incident_threshold"]:
                active["severity"] = "high"
        if active:
            yield active


class SIEM:
    def __init__(self, root=ROOT, db_path=None, config_override=None):
        self.root = Path(root)
        self.config = json.loads((self.root/"config.json").read_text(encoding="utf-8"))
        if config_override:
            self.config.update(config_override)
        self.db_path = Path(db_path) if db_path else self.root/self.config["database"]
        if not 1 <= self.config["window_step"] <= self.config["window_size"]:
            raise ValueError("Шаг окна должен быть в пределах его длины")
        if not 0 < self.config["warning_threshold"] < self.config["incident_threshold"] <= 1:
            raise ValueError("Некорректные пороги модели")
        self.lock = RLock()
        self.model = None
        self.model_info = None
        self.model_error = None
        if self.config["neural_enabled"]:
            try:
                torch.set_num_threads(min(2, torch.get_num_threads()))
                self.model, self.model_info = load_model(self.root/self.config["model_path"])
                if self.config["window_size"] != self.model_info["window_size"]:
                    raise ValueError("Длина окна не совпадает с параметрами обученной модели")
            except (OSError, RuntimeError, ValueError, KeyError) as exc:
                self.model_error = str(exc)
                self.model = None
        self.default_rules = validate_rules(json.loads((self.root/"rules.json").read_text(encoding="utf-8")))
        with self.lock, closing(connect(self.db_path)) as db, db:
            sources, migrated = upgrade_windows_events(db)
            if migrated:
                self._correlate(db, sorted(sources))
        self.migrated_windows_events = migrated

    def rules(self, db=None):
        if db is None:
            with closing(connect(self.db_path)) as conn:
                return self.rules(conn)
        row = db.execute("SELECT value FROM settings WHERE key='rules'").fetchone()
        return json.loads(row[0]) if row else self.default_rules

    def set_rules(self, rules):
        validate_rules(rules)
        with self.lock, closing(connect(self.db_path)) as db, db:
            db.execute("INSERT INTO settings VALUES ('rules',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                       (json.dumps(rules, ensure_ascii=False),))
            count = self._correlate(db)
        return {"rules": rules, "alerts": count}

    def _correlate(self, db, sources=None):
        rules = self.rules(db) if self.config["rules_enabled"] else []
        if sources is None:
            sources = [r[0] for r in db.execute("SELECT DISTINCT source FROM events")]
        for source in sources:
            events = read_events(db, source)
            alerts = list(detect(events, rules))
            if self.model is not None:
                alerts.extend(neural_alerts(self.model, events, self.config))
            sync_alerts(db, source, alerts)
        return db.execute("SELECT count(*) FROM alerts").fetchone()[0]

    def import_text(self, text, fmt="auto", year=None):
        if not isinstance(text, str):
            raise ValueError("Требуется текст журнала")
        if year is not None and (type(year) is not int or not 1970 <= year <= 2100):
            raise ValueError("Год syslog должен быть между 1970 и 2100")
        start = time.perf_counter()
        events, errors = parse_logs(text, fmt, year)
        with self.lock, closing(connect(self.db_path)) as db, db:
            inserted = insert_events(db, events)
            total_alerts = self._correlate(db, sorted({e.source for e in events})) if inserted else db.execute(
                "SELECT count(*) FROM alerts").fetchone()[0]
        return dict(parsed=len(events), inserted=inserted, duplicates=len(events)-inserted,
                    errors=errors[:100], errors_count=len(errors), alerts=total_alerts,
                    seconds=round(time.perf_counter()-start, 4))

    def recalculate(self):
        start = time.perf_counter()
        with self.lock, closing(connect(self.db_path)) as db, db:
            count = self._correlate(db)
        return {"alerts":count, "seconds":round(time.perf_counter()-start,4)}

    def stats(self):
        with closing(connect(self.db_path)) as db:
            scalar = lambda query: db.execute(query).fetchone()[0]
            groups = lambda table, col: {r[0]:r[1] for r in db.execute(f"SELECT {col},count(*) FROM {table} GROUP BY {col}")}
            days = [dict(r) for r in db.execute("SELECT substr(timestamp,1,10) AS date, count(*) AS count FROM events GROUP BY date ORDER BY date DESC LIMIT 14")]
            return dict(events=scalar("SELECT count(*) FROM events"), alerts=scalar("SELECT count(*) FROM alerts"),
                        sources=scalar("SELECT count(DISTINCT source) FROM events"),
                        high=scalar("SELECT count(*) FROM alerts WHERE severity='high'"),
                        event_types=groups("events","event_type"), severity=groups("alerts","severity"),
                        detectors=groups("alerts","detector"), days=list(reversed(days)),
                        model_loaded=self.model is not None, model_error=self.model_error,
                        model_enabled=self.config["neural_enabled"],
                        window_size=self.config["window_size"], window_step=self.config["window_step"],
                        warning_threshold=self.config["warning_threshold"], incident_threshold=self.config["incident_threshold"])

    def listing(self, kind, query):
        if kind not in ("events", "alerts"):
            raise ValueError("Неизвестный ресурс")
        limit = max(1, min(500, int(query.get("limit", 100))))
        offset = max(0, int(query.get("offset", 0)))
        columns = ("source", "event_type", "result", "subject") if kind == "events" else ("source", "severity", "detector", "rule_id")
        conditions, args = [], []
        for col in columns:
            if query.get(col):
                conditions.append(f"{col}=?")
                args.append(query[col])
        q = query.get("q","").strip()
        if q:
            fields = ("source","subject","object","raw","event_type","attributes") if kind == "events" else ("title","source","rule_id","description")
            conditions.append("("+" OR ".join(f"instr(lower({col}),lower(?))>0" for col in fields)+")")
            args.extend([q]*len(fields))
        order = "timestamp" if kind == "events" else "end"
        where = " WHERE "+" AND ".join(conditions) if conditions else ""
        with closing(connect(self.db_path)) as db:
            total = db.execute(f"SELECT count(*) FROM {kind}"+where,args).fetchone()[0]
            rows = db.execute(f"SELECT * FROM {kind}"+where+f" ORDER BY {order} DESC,id DESC LIMIT ? OFFSET ?",
                              [*args,limit,offset])
            items = []
            for row in rows:
                if kind == "events":
                    items.append(row_event(row).to_dict())
                else:
                    d = dict(row)
                    d.pop("fingerprint")
                    d["event_count"] = db.execute("SELECT count(*) FROM alert_events WHERE alert_id=?",(d["id"],)).fetchone()[0]
                    items.append(d)
        return {"items":items,"total":total,"limit":limit,"offset":offset}

    def alert(self, aid):
        with closing(connect(self.db_path)) as db:
            return alert_detail(db, aid)

    def training_info(self):
        path = self.root/self.config["model_path"]
        metrics = path.with_name("training_metrics.json")
        return json.loads(metrics.read_text(encoding="utf-8")) if metrics.exists() else None

    def load_demo(self):
        results = []
        for file, fmt in [("linux_auth.log", "linux"), ("windows_security.json", "windows-json")]:
            results.append(self.import_text((self.root/"samples"/file).read_text(encoding="utf-8"),fmt,2025))
        return {"files":results, "inserted":sum(r["inserted"] for r in results),
                "alerts":results[-1]["alerts"]}

    def collect_windows(self, channel="Security", limit=500):
        validate_request(channel, limit)
        started = time.perf_counter()
        records = collect_windows_log(channel, limit)
        converted = json.dumps(records, ensure_ascii=False, indent=2)
        export_dir = self.db_path.parent / "exports"
        export_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        name = f"windows-{channel.lower()}-{stamp}-{uuid.uuid4().hex[:8]}.json"
        path = export_dir / name
        path.write_text(converted, encoding="utf-8")
        result = self.import_text(converted, "windows-json")
        result.update(channel=channel, requested=limit, collected=len(records),
                      export_name=name, export_path=str(path.resolve()),
                      seconds=round(time.perf_counter()-started, 4))
        return result

    def collected_export(self, name):
        if not re.fullmatch(r"windows-(security|system|application)-\d{8}T\d{6}Z-[0-9a-f]{8}\.json", name):
            return None
        directory = (self.db_path.parent / "exports").resolve()
        path = (directory / name).resolve()
        if path.parent != directory or not path.is_file():
            return None
        return path.read_bytes()
