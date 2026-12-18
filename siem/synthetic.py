from datetime import datetime, timedelta, timezone
import random
from .events import event

SCENARIOS = ("normal", "brute_force", "privilege_process", "remote_access", "log_clear")


def sequences(count, seed, begin, length=32):
    rng = random.Random(seed)
    for n in range(count):
        kind = SCENARIOS[n % len(SCENARIOS)] if n % 5 else "normal"
        if n % 2 == 0:
            kind = "normal"
        else:
            kind = SCENARIOS[1 + (n//2) % 4]
        start = begin + timedelta(hours=n*2, minutes=rng.randrange(60))
        host = f"host-{rng.randrange(1000)}"
        user = rng.choice(["alice", "bob", "svc_backup", "ivan", "olga", "operator", "admin"])
        ip = f"192.0.2.{rng.randrange(1, 254)}"
        platform = rng.choice(["windows", "linux"])
        data = []
        clock = 0

        def add(t, proc="-", outcome="success", who=user, address="-", marked=False, command="-"):
            nonlocal clock
            clock += rng.randint(2, 15)
            data.append(event(start + timedelta(seconds=clock), host, t, who, proc,
                              outcome, platform=platform, process=proc, ip=address,
                              command=command, synthetic_scenario=kind if marked else "normal"))

        def benign():
            roll = rng.random()
            if roll < .22:
                add("auth_success", "sshd" if platform == "linux" else "winlogon", address=ip)
            elif roll < .30:
                add("auth_failure", "sshd" if platform == "linux" else "winlogon", "failure",
                    address=f"198.51.100.{rng.randrange(1,255)}")
            elif roll < .72:
                add("process", rng.choice(["python", "explorer.exe", "notepad.exe", "bash", "systemd", "cron", "office.exe"]))
            elif roll < .82:
                add("privilege", "sudo" if platform == "linux" else "services.exe")
            elif roll < .92:
                add("file_access", "document.txt")
            else:
                add("network", "browser", address="203.0.113.4")
        pattern = []
        if kind == "brute_force":
            pattern = [("auth_failure", "sshd" if platform == "linux" else "winlogon", "failure", user, ip)] * rng.randint(5, 9)
            pattern += [("auth_success", "sshd" if platform == "linux" else "winlogon", "success", user, ip)]
        elif kind == "privilege_process":
            pattern = [("auth_success", "sshd", "success", user, ip),
                       ("privilege", "sudo", "success", user, "-"),
                       ("process", rng.choice(["powershell.exe", "nc", "ncat"]), "success", user, "-")]
        elif kind == "remote_access":
            pattern = [("auth_success", "sshd", "success", user, ip),
                       ("process", rng.choice(["anydesk.exe", "teamviewer.exe", "rustdesk"]), "success", user, "-")]
        elif kind == "log_clear":
            pattern = [("log_clear", "audit" if platform == "linux" else "eventlog", "success", user, "-")]
        offset = rng.randrange(max(1, length-len(pattern)+1))
        for _ in range(offset):
            benign()
        for args in pattern:
            add(*args, marked=True)
        while len(data) < length:
            benign()
        yield data, int(kind != "normal"), kind


def dataset(count, seed, year, month, length=32):
    return list(sequences(count, seed, datetime(year, month, 1, tzinfo=timezone.utc), length))
