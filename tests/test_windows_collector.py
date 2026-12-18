import io
import json
import subprocess
from pathlib import Path
import pytest
from siem import windows_collector as collector
from siem.events import parse_windows
from siem.service import SIEM
from siem.api import API

XML = """<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><Provider Name="Microsoft-Windows-Security-Auditing"/>
<EventID>4625</EventID><Version>0</Version><Level>0</Level>
<TimeCreated SystemTime="2025-12-16T12:00:00.1234567Z"/>
<EventRecordID>12345</EventRecordID><Channel>Security</Channel><Computer>LAB-PC</Computer></System>
<EventData><Data Name="TargetUserName">Тестовый пользователь</Data>
<Data Name="IpAddress">192.0.2.10</Data><Data>без имени</Data></EventData>
</Event></Events>"""


def fake_windows(monkeypatch, code=0, stdout=b"", stderr=b""):
    monkeypatch.setattr(collector, "is_windows", lambda: True)
    calls = []
    def run(args, **kwargs):
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(args, code, stdout, stderr)
    monkeypatch.setattr(collector.subprocess, "run", run)
    return calls


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16le", "utf-8"])
def test_collector_conversion(monkeypatch, encoding):
    calls = fake_windows(monkeypatch, stdout=XML.encode(encoding))
    records = collector.collect_windows_log("Security", 500)
    assert len(records) == 1
    record=records[0]
    assert record["Channel"] == "Security" and record["EventRecordID"] == "12345"
    assert record["EventData"]["TargetUserName"] == "Тестовый пользователь"
    assert record["EventData"]["Data_1"] == "без имени"
    event = parse_windows(record)
    assert event.event_type == "auth_failure" and event.subject == "Тестовый пользователь"
    assert event.attributes["ip"] == "192.0.2.10"
    assert calls[0][0][1:] == ["qe","Security","/rd:true","/c:500","/f:xml","/e:Events","/uni:true"]
    assert calls[0][1]["timeout"] == 120 and "shell" not in calls[0][1]


@pytest.mark.parametrize("channel,limit", [("Security",0),("Other",500),("Security",5001),
                                           ("Security",True),("Security","500")])
def test_validate_request(channel,limit):
    with pytest.raises(ValueError):
        collector.validate_request(channel,limit)


def test_permission_error(monkeypatch):
    fake_windows(monkeypatch,code=5,stderr="Access is denied.".encode("utf-16le"))
    with pytest.raises(collector.CollectorPermissionError,match="администратора"):
        collector.collect_windows_log()


def test_invalid_xml(monkeypatch):
    fake_windows(monkeypatch,stdout=b"<Events><Event>")
    with pytest.raises(collector.CollectorError,match="некорректный XML"):
        collector.collect_windows_log()


def test_timeout(monkeypatch):
    monkeypatch.setattr(collector,"is_windows",lambda:True)
    def timeout(*args,**kwargs):
        raise subprocess.TimeoutExpired("wevtutil",120)
    monkeypatch.setattr(collector.subprocess,"run",timeout)
    with pytest.raises(collector.CollectorError,match="120 секунд"):
        collector.collect_windows_log()


def test_system_channel_not_security():
    e=parse_windows({"EventID":4625,"TimeCreated":"2025-12-16T12:00:00Z","Computer":"LAB",
                     "Channel":"Application","Provider":"SomeApp"})
    assert e.event_type == "other" and e.attributes["channel"] == "Application"


def call(api,method,path,body=None):
    payload=json.dumps(body).encode() if body is not None else b""
    env={"REQUEST_METHOD":method,"PATH_INFO":path,"QUERY_STRING":"","CONTENT_LENGTH":str(len(payload)),
         "wsgi.input":io.BytesIO(payload),"HTTP_HOST":"127.0.0.1:8765"}
    start=[]
    raw=b"".join(api(env,lambda value,headers:start.extend([value,headers])))
    return start[0],dict(start[1]),raw


def test_api_collect_and_export(tmp_path,monkeypatch):
    fake_windows(monkeypatch,stdout=XML.encode("utf-16le"))
    service=SIEM(db_path=tmp_path/"local.sqlite3")
    api=API(service)
    response=call(api,"POST","/api/windows/collect",{"channel":"Security","limit":500})
    assert response[0].startswith("200")
    r=json.loads(response[2])
    assert r["collected"]==1 and r["parsed"]==1 and r["inserted"]==1 and r["errors_count"]==0
    saved=Path(r["export_path"])
    assert saved.parent==tmp_path/"exports" and saved.is_file()
    assert service.stats()["events"]==1
    assert service.listing("events",{"event_type":"auth_failure"})["total"]==1
    dl=call(api,"GET","/api/windows/export/"+r["export_name"])
    assert dl[0].startswith("200") and "attachment" in dl[1]["Content-Disposition"]
    assert json.loads(dl[2])[0]["EventRecordID"]=="12345"
    again=json.loads(call(api,"POST","/api/windows/collect",{"channel":"Security","limit":500})[2])
    assert again["duplicates"]==1 and again["inserted"]==0
    assert call(api,"GET","/api/windows/export/not-a-log.json")[0].startswith("404")
    assert call(api,"POST","/api/windows/collect",{"channel":"Custom","limit":500})[0].startswith("400")
    fake_windows(monkeypatch,code=5,stderr=b"Access is denied")
    assert call(api,"POST","/api/windows/collect",{"channel":"Security","limit":500})[0].startswith("403")


def test_button_markup_and_script(tmp_path):
    service=SIEM(db_path=tmp_path/"ui.sqlite3")
    api=API(service)
    html=call(api,"GET","/")[2].decode()
    js=call(api,"GET","/app.js")[2].decode()
    assert 'id="collect-form"' in html and 'Получить и проверить журнал' in html
    assert 'api("windows/collect","POST"' in js and 'collect-form' in js
