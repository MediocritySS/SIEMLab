from datetime import datetime
import json
from pathlib import Path
from siem.synthetic import dataset

ROOT = Path(__file__).resolve().parent / "samples"


def linux_line(e):
    head = f"{e.timestamp} {e.source}"
    user, proc = e.subject, e.attributes["process"]
    ip = e.attributes.get("ip", "-")
    kind = e.event_type
    if kind in ("auth_success", "auth_failure"):
        tag = "Accepted" if kind == "auth_success" else "Failed"
        return f"{head} sshd[1201]: {tag} password for {user} from {ip} port 22000 ssh2"
    if kind == "privilege":
        return f"{head} sudo[1202]: {user} : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id"
    if kind == "process":
        return f'{head} auditd[1203]: type=EXECVE user={user} exe="{proc}"'
    if kind == "file_access":
        return f'{head} audit[1204]: type=PATH user={user} name="/home/{user}/document.txt"'
    if kind == "network":
        return f"{head} network: user={user} dst={ip}"
    if kind == "log_clear":
        return f"{head} audit: log_clear user={user}"
    return f"{head} systemd: completed routine task"


def windows_record(e):
    kind = e.event_type
    code = {"auth_success":4624,"auth_failure":4625,"privilege":4672,"process":4688,
            "file_access":4663,"network":5156,"log_clear":1102}.get(kind, 1000)
    attrs = dict(TargetUserName=e.subject, SubjectUserName=e.subject,
                 IpAddress=e.attributes.get("ip","-"), ProcessName=e.attributes["process"])
    if kind == "process":
        attrs.update(NewProcessName=e.attributes["process"], CommandLine="-")
    if kind == "file_access":
        attrs["ObjectName"] = "document.txt"
    return {"TimeCreated":e.timestamp,"Computer":e.source,"EventID":code,"EventData":attrs}


def generate():
    ROOT.mkdir(exist_ok=True)
    linux, windows, annotations = [], [], []
    for i, (events, label, scenario) in enumerate(dataset(16, 201, 2025, 9)):
        platform = "linux" if (i//2 + i%2) % 2 == 0 else "windows"
        host = f"{'lnx' if platform=='linux' else 'win'}-{i+1:02d}"
        marked = []
        for e in events:
            e.source = host
            if e.attributes["synthetic_scenario"] != "normal":
                marked.append(e.timestamp)
            if platform == "linux":
                linux.append(linux_line(e))
            else:
                windows.append(windows_record(e))
        annotations.append(dict(source=host, platform=platform, scenario=scenario,
                                label=label, event_count=len(events), marked_timestamps=marked))
    (ROOT/"linux_auth.log").write_text("\n".join(linux)+"\n", encoding="utf-8")
    (ROOT/"windows_security.json").write_text(json.dumps(windows,ensure_ascii=False,indent=2),encoding="utf-8")
    (ROOT/"annotations.json").write_text(json.dumps(annotations,ensure_ascii=False,indent=2),encoding="utf-8")
    print(f"Linux: {len(linux)}, Windows: {len(windows)}, sessions: {len(annotations)}")


if __name__ == "__main__":
    generate()
