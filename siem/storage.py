import hashlib
import json
import sqlite3
from pathlib import Path
from .events import Event, parse_windows
from .windows_events import WINDOWS_NORMALIZER_VERSION

SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, source TEXT NOT NULL,
  event_type TEXT NOT NULL, subject TEXT NOT NULL, object TEXT NOT NULL,
  result TEXT NOT NULL, attributes TEXT NOT NULL, raw TEXT NOT NULL,
  fingerprint TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS event_time_idx ON events(timestamp);
CREATE INDEX IF NOT EXISTS event_type_idx ON events(event_type);
CREATE INDEX IF NOT EXISTS event_subject_idx ON events(subject);
CREATE INDEX IF NOT EXISTS event_source_idx ON events(source,timestamp);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY, detector TEXT NOT NULL, rule_id TEXT NOT NULL, title TEXT NOT NULL,
  description TEXT NOT NULL, severity TEXT NOT NULL, source TEXT NOT NULL,
  start TEXT NOT NULL, end TEXT NOT NULL, probability REAL, windows_count INTEGER NOT NULL,
  fingerprint TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS alert_source_idx ON alerts(source,end);
CREATE TABLE IF NOT EXISTS alert_events (
  alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  event_id INTEGER NOT NULL REFERENCES events(id),
  attention REAL, position INTEGER NOT NULL,
  PRIMARY KEY(alert_id,event_id)
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def connect(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=30)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(SCHEMA)
    return db


def row_event(row):
    return Event(id=row["id"], timestamp=row["timestamp"], source=row["source"],
                 event_type=row["event_type"], subject=row["subject"], object=row["object"],
                 result=row["result"], attributes=json.loads(row["attributes"]), raw=row["raw"])


def event_fields(e):
    attrs = json.dumps(e.attributes, ensure_ascii=False, sort_keys=True)
    fields = (e.timestamp, e.source, e.event_type, e.subject, e.object, e.result, attrs, e.raw)
    fingerprint = hashlib.sha256(json.dumps(fields, ensure_ascii=False).encode()).hexdigest()
    return fields, fingerprint


def insert_events(db, events):
    count = 0
    for e in events:
        fields, fingerprint = event_fields(e)
        cursor = db.execute(
            "INSERT OR IGNORE INTO events(timestamp,source,event_type,subject,object,result,attributes,raw,fingerprint)"
            " VALUES (?,?,?,?,?,?,?,?,?)", (*fields, fingerprint))
        count += cursor.rowcount
    return count


def upgrade_windows_events(db):
    key = "windows_normalizer_version"
    current = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    if current and current[0] == str(WINDOWS_NORMALIZER_VERSION):
        return set(), 0
    sources, count = set(), 0
    rows = db.execute("SELECT * FROM events WHERE json_extract(attributes,'$.platform')='windows'").fetchall()
    for row in rows:
        old = row_event(row)
        record = old.attributes.get("data")
        if not isinstance(record, dict):
            continue
        try:
            updated = parse_windows(record, raw=old.raw)
        except (TypeError, ValueError, KeyError):
            continue
        updated.timestamp, updated.source = old.timestamp, old.source
        fields, fingerprint = event_fields(updated)
        if fields == event_fields(old)[0]:
            continue
        if db.execute("SELECT 1 FROM events WHERE fingerprint=? AND id!=?",
                      (fingerprint, row["id"])).fetchone():
            fingerprint = row["fingerprint"]
        db.execute("""UPDATE events SET event_type=?,subject=?,object=?,result=?,attributes=?,fingerprint=?
                      WHERE id=?""", (updated.event_type, updated.subject, updated.object,
                                     updated.result, fields[6], fingerprint, row["id"]))
        sources.add(old.source)
        count += 1
    db.execute("INSERT INTO settings VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
               (key, str(WINDOWS_NORMALIZER_VERSION)))
    return sources, count


def read_events(db, source):
    return [row_event(r) for r in db.execute(
        "SELECT * FROM events WHERE source=? ORDER BY timestamp,id", (source,))]


def sync_alerts(db, source, alerts):
    keep = set()
    for a in alerts:
        fingerprint = hashlib.sha256(json.dumps(
            [source, a["detector"], a["rule_id"], a["event_ids"]]).encode()).hexdigest()
        fields = [a[k] for k in ("detector", "rule_id", "title", "description", "severity",
                                 "source", "start", "end", "probability", "windows_count")]
        db.execute("""INSERT INTO alerts(detector,rule_id,title,description,severity,source,start,end,
                   probability,windows_count,fingerprint) VALUES (?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(fingerprint) DO UPDATE SET title=excluded.title,
                   description=excluded.description,severity=excluded.severity,
                   probability=excluded.probability,windows_count=excluded.windows_count""",
                   (*fields, fingerprint))
        aid = db.execute("SELECT id FROM alerts WHERE fingerprint=?", (fingerprint,)).fetchone()[0]
        keep.add(aid)
        db.execute("DELETE FROM alert_events WHERE alert_id=?", (aid,))
        db.executemany("INSERT INTO alert_events VALUES (?,?,?,?)",
                       [(aid, eid, a["attention"].get(eid), i) for i,eid in enumerate(a["event_ids"])])
    rows = db.execute("SELECT id FROM alerts WHERE source=?", (source,)).fetchall()
    db.executemany("DELETE FROM alerts WHERE id=?", [(r[0],) for r in rows if r[0] not in keep])


def alert_detail(db, aid):
    alert = db.execute("SELECT * FROM alerts WHERE id=?", (aid,)).fetchone()
    if alert is None:
        return None
    result = dict(alert)
    result.pop("fingerprint")
    result["events"] = []
    for row in db.execute("""SELECT e.*,ae.attention FROM alert_events ae
                          JOIN events e ON e.id=ae.event_id WHERE ae.alert_id=?
                          ORDER BY ae.position""", (aid,)):
        item = row_event(row).to_dict()
        item["attention"] = row["attention"]
        result["events"].append(item)
    return result
