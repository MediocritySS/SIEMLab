import argparse
import json
from pathlib import Path
import sys
import tempfile
import time
from siem.service import SIEM, ROOT
from siem.synthetic import dataset
from make_samples import linux_line, windows_record

RULE_FOR = {"brute_force":"BRUTE_FORCE","privilege_process":"PRIVILEGE_PROCESS",
            "remote_access":"REMOTE_ACCESS","log_clear":"LOG_CLEAR"}


def peak_rss_bytes():
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes
        class Counters(ctypes.Structure):
            _fields_=[("cb",wintypes.DWORD),("PageFaultCount",wintypes.DWORD),
                      *[(name,ctypes.c_size_t) for name in (
                        "PeakWorkingSetSize","WorkingSetSize","QuotaPeakPagedPoolUsage",
                        "QuotaPagedPoolUsage","QuotaPeakNonPagedPoolUsage","QuotaNonPagedPoolUsage",
                        "PagefileUsage","PeakPagefileUsage")]]
        kernel32=ctypes.WinDLL("kernel32",use_last_error=True)
        kernel32.GetCurrentProcess.restype=wintypes.HANDLE
        psapi=ctypes.WinDLL("psapi",use_last_error=True)
        psapi.GetProcessMemoryInfo.argtypes=[wintypes.HANDLE,ctypes.POINTER(Counters),wintypes.DWORD]
        psapi.GetProcessMemoryInfo.restype=wintypes.BOOL
        c=Counters()
        c.cb=ctypes.sizeof(c)
        if psapi.GetProcessMemoryInfo(kernel32.GetCurrentProcess(),ctypes.byref(c),c.cb):
            return c.PeakWorkingSetSize
        return None
    import resource
    mem=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(mem if sys.platform=="darwin" else mem*1024)


def score(service,annotations):
    alerts=service.listing("alerts",{"limit":500})["items"]
    total=service.stats()["alerts"]
    while len(alerts)<total:
        alerts.extend(service.listing("alerts",{"limit":500,"offset":len(alerts)})["items"])
    normal={a["source"] for a in annotations if not a["label"]}
    anomalous={a["source"]:a for a in annotations if a["label"]}
    findings={}
    for detector in ("rule","neural","hybrid"):
        selected=[a for a in alerts if detector=="hybrid" or a["detector"]==detector]
        hits=set()
        correct_alerts,false_alerts,unmatched=0,0,0
        for a in selected:
            if a["source"] in normal:
                false_alerts+=1
                continue
            expected=anomalous.get(a["source"])
            if expected is None:
                unmatched+=1
                continue
            times={e["timestamp"] for e in service.alert(a["id"])["events"]}
            correct_rule=a["detector"]=="neural" or a["rule_id"]==RULE_FOR[expected["scenario"]]
            if correct_rule and times.intersection(expected["marked_timestamps"]):
                correct_alerts+=1
                hits.add(a["source"])
            else:
                unmatched+=1
        findings[detector]=dict(scenarios_detected=len(hits),scenarios_total=len(anomalous),
                                 recall=len(hits)/len(anomalous),alerts=len(selected),
                                 correct_alerts=correct_alerts,normal_activity_alerts=false_alerts,
                                 unmatched_alerts=unmatched,false_alert_share=false_alerts/max(1,len(selected)))
    return findings


def run():
    result={}
    with tempfile.TemporaryDirectory(prefix="siem_eval_") as temp:
        db=Path(temp)/"demo.sqlite3"
        service=SIEM(db_path=db)
        start=time.perf_counter()
        imported=service.load_demo()
        elapsed=time.perf_counter()-start
        annotations=json.loads((ROOT/"samples"/"annotations.json").read_text(encoding="utf-8"))
        result["demo"]={"events":imported["inserted"],"seconds":elapsed,
                        "events_per_second":imported["inserted"]/elapsed,
                        "database_bytes":db.stat().st_size,
                        "peak_process_rss_bytes":peak_rss_bytes(),
                        "scores":score(service,annotations),"imports":imported["files"]}
        linux,windows=[],[]
        for i,(events,_,_) in enumerate(dataset(160,771,2025,10)):
            for e in events:
                e.source=f"benchmark-{i:03d}"
                if i%2:
                    windows.append(windows_record(e))
                else:
                    linux.append(linux_line(e))
        db=Path(temp)/"large.sqlite3"
        service=SIEM(db_path=db)
        start=time.perf_counter()
        a=service.import_text("\n".join(linux),"linux")
        b=service.import_text(json.dumps(windows),"windows-json")
        elapsed=time.perf_counter()-start
        count=a["inserted"]+b["inserted"]
        result["benchmark"]={"events":count,"seconds":elapsed,"events_per_second":count/elapsed,
                             "database_bytes":db.stat().st_size,"peak_process_rss_bytes":peak_rss_bytes(),
                             "alerts":b["alerts"],"parse_errors":a["errors_count"]+b["errors_count"]}
    result["notes"]=["Учебные синтетические журналы, не реальная инфраструктура.",
                     "Время включает парсинг, запись SQLite, корреляцию и сохранение оповещений; загрузка модели не включена.",
                     "Пиковый RSS — максимум рабочего набора всего процесса, включая Python, PyTorch и предыдущий прогон.",
                     "Показатели нейронной модели на независимой тестовой выборке сохранены отдельно в training_metrics.json.",
                     "Доля ложных оповещений = оповещения на штатных источниках / все оповещения."]
    out=ROOT/"artifacts"/"evaluation.json"
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf-8")
    print(json.dumps(result,ensure_ascii=False,indent=2))


if __name__=="__main__":
    run()
