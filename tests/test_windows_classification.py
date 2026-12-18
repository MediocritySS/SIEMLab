import json
from contextlib import closing
from pathlib import Path
import pytest
import torch
from siem.events import parse_windows, Event, EVENT_TYPES
from siem.model import encode
from siem.service import SIEM
from siem.storage import connect, insert_events, row_event, upgrade_windows_events
from siem.windows_events import SECURITY_EVENTS


def record(code, keywords="0x8020000000000000", **fields):
    return {"EventID":code,"TimeCreated":"2025-12-16T12:00:00Z",
            "Computer":"TEST-PC","Channel":"Security","Provider":"Microsoft-Windows-Security-Auditing",
            "Keywords":keywords,"EventRecordID":str(code),"EventData":{"SubjectUserName":"demo",**fields}}


@pytest.mark.parametrize("code,category", [
    (5379,"credential_access"), (5382,"credential_access"),
    (4798,"group_query"), (4799,"group_query"), (4904,"audit_policy"), (4905,"audit_policy"),
    (4634,"session"), (4689,"process_exit"), (4720,"account_management"),
    (4698,"scheduled_task"), (4657,"registry"), (4732,"group_management"),
    (4648,"auth_attempt"), (4776,"auth_attempt"),
])
def test_security_codes(code,category):
    e = parse_windows(record(code))
    assert e.event_type == category and e.result == "success"
    assert e.attributes["event_name"] != f"Событие Windows №{code}"
    assert e.attributes["result_source"] == "audit_keywords"
    assert e.attributes["event_id"] == str(code)
    assert category in EVENT_TYPES


def test_all_catalog_categories_valid():
    assert all(kind in EVENT_TYPES and title and result in ("success","failure","unknown")
               for kind, title, result in SECURITY_EVENTS.values())


@pytest.mark.parametrize("flag,result", [("0x8010000000000000","failure"),
    ("0x8020000000000000","success"), ("0x8030000000000000","unknown"),
    ("Audit Failure","failure"), ("Аудит успеха","success"), ("0","unknown")])
def test_audit_metadata_even_for_unmapped_id(flag,result):
    e = parse_windows(record(9999,flag))
    assert e.event_type == "other" and e.result == result
    assert "9999" in e.attributes["event_name"]


def test_nonsecurity_id_not_mislabeled():
    r = record(5379,"0")
    r["Channel"]="Application"
    r["Provider"]="Example"
    e=parse_windows(r)
    assert e.event_type=="other" and e.result=="unknown"


def test_object_and_subject():
    e = parse_windows(record(4798,TargetUserName="Target"))
    assert e.subject=="demo" and e.object=="Target"
    e = parse_windows(record(5379,TargetName="ExampleCredential"))
    assert e.object=="ExampleCredential"


def test_model_compatibility():
    e=parse_windows(record(5379))
    alias=Event(e.timestamp,e.source,"other",e.subject,e.object,e.result,e.attributes,e.raw)
    assert all(torch.equal(x,y) for x,y in zip(encode([e],32),encode([alias],32)))


def test_database_migration_preserves_ids_raw_and_deduplicates(tmp_path):
    db_path=tmp_path/"old.sqlite3"
    r=record(5379)
    original=parse_windows(r)
    old_attrs=dict(original.attributes)
    old_attrs.pop("event_name")
    old_attrs.pop("result_source")
    old=Event(original.timestamp,original.source,"other",original.subject,"Security","unknown",
              old_attrs,original.raw)
    with closing(connect(db_path)) as db, db:
        insert_events(db,[old])
        old_id=db.execute("SELECT id FROM events").fetchone()[0]
    service=SIEM(db_path=db_path)
    assert service.migrated_windows_events==1
    assert service.stats()["events"]==1
    e=service.listing("events",{"limit":10})["items"][0]
    assert e["id"]==old_id and e["raw"]==old.raw
    assert e["event_type"]=="credential_access" and e["result"]=="success"
    assert service.import_text(json.dumps([r],ensure_ascii=False),"windows-json")["duplicates"]==1
    assert SIEM(db_path=db_path).migrated_windows_events==0
