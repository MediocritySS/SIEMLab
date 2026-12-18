import io
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest
import torch
from siem.events import parse_logs, parse_linux, parse_windows, timestamp
from siem.model import encode, load_model, predict, windows
from siem.rules import detect, validate_rules
from siem.service import SIEM, ROOT
from siem.api import API


@pytest.fixture
def service(tmp_path):
    return SIEM(db_path=tmp_path/"test.sqlite3")


def test_linux_auth():
    e = parse_linux("Dec  2 12:01:02 host sshd[123]: Failed password for invalid user anna from 192.0.2.3 port 41 ssh2",2025)
    assert e.timestamp=="2025-12-02T12:01:02.000+00:00"
    assert e.subject=="anna" and e.event_type=="auth_failure" and e.attributes["ip"]=="192.0.2.3"
    assert e.result=="failure" and e.source=="host"


def test_linux_sudo_and_process():
    text = """2025-12-02T12:01:02Z host sudo: anna : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id
2025-12-02T12:01:03Z host auditd[2]: type=EXECVE user=anna exe="/bin/bash"
invalid log record"""
    e,err=parse_logs(text)
    assert len(e)==2 and len(err)==1
    assert e[0].event_type=="privilege" and e[0].attributes["command"]=="/usr/bin/id"
    assert e[1].event_type=="process" and e[1].subject=="anna"


@pytest.mark.parametrize("fmt,raw",[
    ("windows-json",'{"EventID":4624,"TimeCreated":"2025-01-01T00:00:00Z","Computer":"win","EventData":{"TargetUserName":"Anna","IpAddress":"192.0.2.1"}}'),
    ("windows-csv","EventID,TimeCreated,Computer,TargetUserName,IpAddress\n4624,2025-01-01T00:00:00Z,win,Anna,192.0.2.1"),
    ("windows-text","Event ID: 4624\nTimeCreated: 2025-01-01T00:00:00Z\nComputer: win\nTargetUserName: Anna\nIpAddress: 192.0.2.1"),
    ("windows-xml",'<Events xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><Event><System><EventID>4624</EventID><TimeCreated SystemTime="2025-01-01T00:00:00Z"/><Computer>win</Computer></System><EventData><Data Name="TargetUserName">Anna</Data><Data Name="IpAddress">192.0.2.1</Data></EventData></Event></Events>')
])
def test_windows_formats(fmt,raw):
    events,err=parse_logs(raw,fmt)
    assert not err and len(events)==1
    e=events[0]
    assert (e.event_type,e.subject,e.source,e.attributes["ip"])==("auth_success","Anna","win","192.0.2.1")


def test_windows_ndjson_and_bad():
    valid='{"EventID":4625,"TimeCreated":"2025-01-01T00:00:00Z","Computer":"win"}'
    es,err=parse_logs(valid+"\nnot json\n"+valid,"windows-json")
    assert len(es)==2 and len(err)==1
    assert parse_logs("<!DOCTYPE foo><Event/>","windows-xml")[1]


def test_unknown_event_and_timezone():
    e=parse_windows({"EventID":123,"Timestamp":"2025-01-01T03:00:00+03:00","Computer":"win"})
    assert e.event_type=="other" and e.timestamp=="2025-01-01T00:00:00.000+00:00"


def brute(ip="192.0.2.5",success_ip=None,minutes=1):
    lines=[]
    base=datetime(2025,1,1,tzinfo=timezone.utc)
    for i in range(6):
        ts=base+timedelta(seconds=i) if i<5 else base+timedelta(minutes=minutes)
        phase="Failed" if i<5 else "Accepted"
        lines.append(f"{ts.isoformat()} lab sshd: {phase} password for alice from {ip if i<5 else success_ip or ip} port 22 ssh2")
    return "\n".join(lines)


def test_rule_exact_matches(service):
    es,err=parse_logs(brute(),"linux")
    assert not err
    for i,e in enumerate(es,1):e.id=i
    result=list(detect(es,service.rules()))
    assert len(result)==1 and result[0]["rule_id"]=="BRUTE_FORCE" and result[0]["event_ids"]==list(range(1,7))


def test_rule_context_and_window(service):
    for text in [brute(success_ip="192.0.2.6"),brute(minutes=8),brute().replace("Accepted password for alice","Accepted password for bob")]:
        es,_=parse_logs(text)
        assert not list(detect(es,service.rules()))


def test_rule_validation(service):
    rules=service.rules()
    bad=json.loads(json.dumps(rules))
    bad[0]["steps"][0]["count"]=0
    with pytest.raises(ValueError):validate_rules(bad)
    with pytest.raises(ValueError):validate_rules(rules+rules)


def test_storage_duplicate_and_details(service):
    r=service.import_text(brute())
    assert r["inserted"]==6
    again=service.import_text(brute())
    assert again["duplicates"]==6 and again["inserted"]==0
    rules=service.listing("alerts",{"detector":"rule"})["items"]
    assert len(rules)==1
    aid=rules[0]["id"]
    assert len(service.alert(aid)["events"])==6
    assert service.listing("events",{"event_type":"auth_failure"})["total"]==5
    assert service.recalculate()["alerts"]==again["alerts"]
    assert service.alert(aid) is not None


def test_rules_update(service):
    service.import_text(brute())
    rules=service.rules()
    rules[0]["enabled"]=False
    service.set_rules(rules)
    assert service.listing("alerts",{"detector":"rule"})["total"]==0
    rules[0]["enabled"]=True
    service.set_rules(rules)
    assert service.listing("alerts",{"detector":"rule"})["total"]==1


def test_model_attention_and_padding(service):
    assert service.model is not None
    es,_=parse_logs(brute())
    c,n,m=encode(es,32)
    assert c.shape==(32,5) and n.shape==(32,10) and m.sum()==6
    probability,attention=next(predict(service.model,[es],32))
    assert 0<=probability<=1 and len(attention)==6 and sum(attention)==pytest.approx(1,abs=1e-5)
    assert len(list(windows(es*8,32,8)))==3


def test_demo_end_to_end(service):
    r=service.load_demo()
    assert r["inserted"]==512
    assert not any(x["errors"] for x in r["files"])
    s=service.stats()
    assert s["events"]==512 and s["sources"]==16 and s["model_loaded"]
    alerts=service.listing("alerts",{"limit":500})["items"]
    annotations=json.loads((ROOT/"samples"/"annotations.json").read_text(encoding="utf-8"))
    expected={a["source"] for a in annotations if a["label"]}
    rule_sources={a["source"] for a in alerts if a["detector"]=="rule"}
    assert rule_sources==expected
    assert any(a["detector"]=="neural" for a in alerts)
    for a in alerts:
        detailed=service.alert(a["id"])
        assert detailed["events"] and all(e["source"]==a["source"] for e in detailed["events"])
        if a["detector"]=="neural":
            assert sum(e["attention"] or 0 for e in detailed["events"])==pytest.approx(1,abs=1e-5)


def call(api,method,path,body=None,query="",host="127.0.0.1:8765",origin=None):
    payload=json.dumps(body).encode() if body is not None else b""
    env={"REQUEST_METHOD":method,"PATH_INFO":path,"QUERY_STRING":query,"CONTENT_LENGTH":str(len(payload)),
         "wsgi.input":io.BytesIO(payload),"HTTP_HOST":host}
    if origin:env["HTTP_ORIGIN"]=origin
    status=[]
    raw=b"".join(api(env,lambda value,headers:status.extend([value,headers])))
    return status[0],raw


def test_api_contract(service):
    api=API(service)
    assert call(api,"GET","/")[0].startswith("200")
    assert call(api,"GET","/app.js")[0].startswith("200")
    status,raw=call(api,"POST","/api/import",{"text":brute(),"format":"linux"})
    assert status.startswith("200") and json.loads(raw)["inserted"]==6
    alerts=json.loads(call(api,"GET","/api/alerts",query="detector=rule")[1])["items"]
    assert len(alerts)==1
    aid=alerts[0]["id"]
    assert len(json.loads(call(api,"GET",f"/api/alerts/{aid}/export")[1])["events"])==6
    assert call(api,"GET","/api/alerts/99999")[0].startswith("404")
    assert call(api,"POST","/api/import",{"text":1})[0].startswith("400")
    assert call(api,"PUT","/api/rules",[])[0].startswith("200")
    assert call(api,"POST","/api/demo",{},origin="http://example.org")[0].startswith("403")
    assert call(api,"GET","/api/stats",host="example.org")[0].startswith("403")


def test_real_http_server(service):
    from threading import Thread
    from urllib.request import build_opener, ProxyHandler, Request
    from wsgiref.simple_server import make_server
    from siem.api import ThreadedServer, create_app
    app, _ = create_app(service)
    with make_server("127.0.0.1",0,app,server_class=ThreadedServer) as server:
        thread=Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            opener=build_opener(ProxyHandler({}))
            base=f"http://127.0.0.1:{server.server_port}"
            with opener.open(base+"/",timeout=5) as resp:
                assert resp.status==200 and "SIEM Lab" in resp.read().decode()
            for path in ("/app.css","/app.js"):
                with opener.open(base+path,timeout=5) as resp:
                    assert resp.status==200 and len(resp.read())>1000
            request=Request(base+"/api/demo",data=b"{}",headers={"Content-Type":"application/json"})
            with opener.open(request,timeout=10) as resp:
                assert json.load(resp)["inserted"]==512
            with opener.open(base+"/api/stats",timeout=5) as resp:
                assert json.load(resp)["events"]==512
        finally:
            server.shutdown()
            thread.join(timeout=5)
