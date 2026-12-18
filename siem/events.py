from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from io import StringIO
import csv
import json
import re
import xml.etree.ElementTree as ET
from .windows_events import classify_windows

EVENT_TYPES = ("auth_success", "auth_failure", "privilege", "process",
               "file_access", "network", "log_clear", "credential_access", "group_query",
               "audit_policy", "auth_attempt", "account_management", "group_management",
               "session", "object_access", "registry", "permissions", "process_exit",
               "service", "scheduled_task", "system", "device", "other")
UTC = timezone.utc


@dataclass
class Event:
    timestamp: str
    source: str
    event_type: str
    subject: str = "-"
    object: str = "-"
    result: str = "unknown"
    attributes: dict = field(default_factory=dict)
    raw: str = ""
    id: int | None = None

    def to_dict(self):
        return asdict(self)


def timestamp(value, year=None):
    value = str(value).strip()
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        dt = None
        for fmt in ("%b %d %H:%M:%S %Y", "%d.%m.%Y %H:%M:%S",
                    "%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S"):
            try:
                dt = datetime.strptime(value + f" {year or datetime.now(UTC).year}"
                                       if fmt.startswith("%b") else value, fmt)
                break
            except ValueError:
                pass
        if dt is None:
            raise ValueError(f"Нераспознанная дата: {value}")
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC).isoformat(timespec="milliseconds")


def event(ts, source, kind, user="-", obj="-", result="unknown", raw="", **attrs):
    if not str(source).strip():
        raise ValueError("Отсутствует источник")
    return Event(timestamp(ts), str(source), kind, str(user or "-"), str(obj or "-"),
                 result, attrs, raw)


SYSLOG = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?|"
    r"[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\s:\[]+)(?:\[\d+\])?:\s*(?P<msg>.*)$")
AUTH = re.compile(r"(Accepted|Failed)\s+\S+\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)", re.I)
SUDO = re.compile(r"^\s*([^\s:]+)\s*:\s*.*?USER=([^;]+)(?:;\s*COMMAND=(.*))?", re.I)


def parse_linux(line, year=None):
    match = SYSLOG.match(line.strip())
    if not match:
        raise ValueError("Нет заголовка syslog (дата, хост, процесс)")
    ts, host, proc, msg = (match.group(x) for x in ("ts", "host", "proc", "msg"))
    ts = timestamp(ts, year)
    attrs = {"platform": "linux", "process": proc, "message": msg}
    auth = AUTH.search(msg)
    if auth:
        ok = auth[1].lower() == "accepted"
        return event(ts, host, "auth_success" if ok else "auth_failure", auth[2], "ssh",
                     "success" if ok else "failure", line, **attrs, ip=auth[3])
    if proc == "sudo":
        sudo = SUDO.search(msg)
        if sudo:
            attrs.update(command=(sudo[3] or "").strip(), target_user=sudo[2].strip())
            failed = bool(re.search(r"not in sudoers|incorrect password|authentication failure", msg, re.I))
            return event(ts, host, "privilege", sudo[1], sudo[2].strip(),
                         "failure" if failed else "success", line, **attrs)
        if "authentication failure" in msg.lower():
            user = re.search(r"(?:^|\s)user=(\S+)", msg)
            return event(ts, host, "privilege", user[1] if user else "-", "sudo", "failure", line, **attrs)
    if "session opened for user" in msg.lower() and proc != "sudo":
        user = re.search(r"session opened for user\s+([^\s(]+)", msg, re.I)
        return event(ts, host, "auth_success", user[1] if user else "-", proc, "success", line, **attrs)
    if "authentication failure" in msg.lower():
        user = re.search(r"(?:^|\s)user=(\S+)", msg)
        ip = re.search(r"(?:^|\s)rhost=(\S+)", msg)
        attrs["ip"] = ip[1] if ip else "-"
        return event(ts, host, "auth_failure", user[1] if user else "-", proc, "failure", line, **attrs)
    kv = dict((m[1], m[2] or m[3] or m[4] or "") for m in re.finditer(
        r'(\w+)=(?:"([^"]*)"|\'([^\']*)\'|([^\s]+))', msg))
    user = kv.get("user", kv.get("acct", kv.get("auid", "-")))
    if "type=EXECVE" in msg or "type=SYSCALL" in msg and "exe" in kv or proc == "process":
        name = kv.get("exe", kv.get("a0", kv.get("process", "-")))
        attrs.update(process=name, command=kv.get("cmd", msg))
        return event(ts, host, "process", user, name,
                     "failure" if kv.get("success") == "no" else "success", line, **attrs)
    if proc == "audit" and ("type=PATH" in msg or "file_access" in msg):
        return event(ts, host, "file_access", user, kv.get("name", "-"), "unknown", line, **attrs)
    if proc == "audit" and ("log_clear" in msg or "type=DAEMON_END" in msg):
        return event(ts, host, "log_clear", user, "audit", "unknown", line, **attrs)
    if proc in ("network", "firewall") or "type=NETFILTER_PKT" in msg:
        attrs["ip"] = kv.get("dst", kv.get("ip", "-"))
        return event(ts, host, "network", user, attrs["ip"], "unknown", line, **attrs)
    return event(ts, host, "other", user, proc, "unknown", line, **attrs)


def pick(data, *names, default="-"):
    for name in names:
        val = data.get(name.casefold())
        if val is not None and str(val).strip() not in ("", "-"):
            return val
    return default


def parse_windows(record, raw=""):
    if not isinstance(record, dict):
        raise ValueError("Событие Windows должно быть объектом")
    d = {str(k).casefold(): v for k, v in record.items()}
    extra = d.get("eventdata", {})
    if isinstance(extra, dict):
        d.update({str(k).casefold(): v for k, v in extra.items()})
    code = str(pick(d, "EventID", "Id", "Event ID", "Код события", default=""))
    ts = pick(d, "TimeCreated", "Date and Time", "Timestamp", "SystemTime", "Date", "Дата и время")
    host = pick(d, "Computer", "MachineName", "ComputerName", "Host", "source", "Компьютер", default="windows")
    if not code or ts == "-":
        raise ValueError("Отсутствует EventID или TimeCreated")
    channel = str(pick(d, "Channel", "LogName", "Журнал", default="Security"))
    provider = str(pick(d, "Provider", "ProviderName", default="-"))
    try:
        numeric_code = int(code)
    except ValueError:
        numeric_code = code
    kind, title, result, result_source = classify_windows(
        numeric_code, channel, provider, pick(d, "Keywords", "KeywordsMask", default="0"))
    user = pick(d, "TargetUserName", "SubjectUserName", "AccountName", "User", "Пользователь")
    if kind in ("process", "privilege", "file_access", "log_clear", "credential_access",
                "group_query", "audit_policy", "account_management", "group_management",
                "object_access", "registry", "permissions", "process_exit", "service",
                "scheduled_task"):
        user = pick(d, "SubjectUserName", "TargetUserName", "User", "AccountName")
    process = pick(d, "NewProcessName", "ProcessName", "Application", "Process")
    ip = pick(d, "IpAddress", "SourceNetworkAddress", "SourceAddress", "RemoteAddress")
    object_fields = {
        "group_query": ["TargetUserName", "TargetSid", "GroupName"],
        "credential_access": ["TargetName", "VaultName", "TargetInfo"],
        "audit_policy": ["EventSourceName", "SourceName", "SubcategoryGuid"],
        "service": ["ServiceName", "ServiceFileName"],
        "scheduled_task": ["TaskName"],
        "process_exit": ["ProcessName"],
        "registry": ["ObjectName", "ObjectValueName"],
        "network": ["DestAddress", "DestinationAddress", "Application"],
    }
    defaults = {"credential_access": "Хранилище учётных данных",
                "group_query": "Локальные группы", "audit_policy": "Политика аудита"}
    obj = pick(d, *object_fields.get(kind, []), "ObjectName", "NewProcessName", "Application",
               "TargetUserName", "DestinationAddress", default=defaults.get(kind, channel))
    metadata = {}
    if any(k in d for k in ("channel", "logname", "журнал")):
        metadata["channel"] = channel
    if provider != "-":
        metadata["provider"] = provider
    return event(ts, host, kind, user, obj, result, raw or json.dumps(record, ensure_ascii=False),
                 platform="windows", event_id=code, event_name=title, result_source=result_source,
                 process=process, ip=ip,
                 command=str(pick(d, "CommandLine", "ProcessCommandLine")),
                 message=str(pick(d, "Message", "Description", "Описание", default="")),
                 data=record, **metadata)


def xml_records(text):
    if re.search(r"<!DOCTYPE|<!ENTITY", text, re.I):
        raise ValueError("DTD и сущности XML не поддерживаются")
    root = ET.fromstring(text)
    def tag(x):
        return x.tag.rsplit("}", 1)[-1]
    for node in root.iter():
        if tag(node) != "Event":
            continue
        record = {}
        event_data = {}
        unnamed_index = 0
        for item in node.iter():
            name = tag(item)
            if name in ("EventID", "Computer", "Channel", "EventRecordID", "Level", "Task", "Opcode", "Keywords"):
                record[name] = item.text or ""
            elif name == "Provider":
                record["Provider"] = item.attrib.get("Name", "")
            elif name == "TimeCreated":
                record[name] = item.attrib.get("SystemTime", "")
            elif name == "Data":
                field_name = item.attrib.get("Name")
                if not field_name:
                    unnamed_index += 1
                    field_name = f"Data_{unnamed_index}"
                event_data[field_name] = item.text or ""
            elif name == "UserData":
                record["UserDataXml"] = ET.tostring(item, encoding="unicode")
        if event_data:
            record["EventData"] = event_data
        yield record


def parse_logs(text, fmt="auto", year=None):
    text = text.lstrip("\ufeff").strip()
    if not text:
        return [], ["Нет записей для импорта"]
    if fmt == "auto":
        if text.startswith("<"):
            fmt = "windows-xml"
        elif text.startswith(("{", "[")):
            fmt = "windows-json"
        elif re.search(r"(?im)^.*(?:EventID|Event ID|Код события).*[;,\t]", text.splitlines()[0]):
            fmt = "windows-csv"
        elif re.search(r"(?im)^\s*(?:EventID|Event ID|Id|Код события)\s*:", text):
            fmt = "windows-text"
        else:
            fmt = "linux"
    events, errors = [], []

    def add(index, fn, *args):
        try:
            events.append(fn(*args))
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError) as exc:
            errors.append(f"Запись {index}: {exc}")

    if fmt == "linux":
        for i, line in enumerate(text.splitlines(), 1):
            if line.strip():
                add(i, parse_linux, line, year)
    elif fmt == "windows-json":
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                data = data.get("events", [data])
            if not isinstance(data, list):
                raise ValueError("Ожидается массив событий")
            for i, record in enumerate(data, 1):
                add(i, parse_windows, record)
        except json.JSONDecodeError:
            for i, line in enumerate(text.splitlines(), 1):
                if line.strip():
                    try:
                        add(i, parse_windows, json.loads(line), line)
                    except json.JSONDecodeError:
                        errors.append(f"Запись {i}: неверный JSON")
    elif fmt == "windows-xml":
        try:
            records = list(xml_records(text))
            for i, record in enumerate(records, 1):
                add(i, parse_windows, record)
            if not records:
                errors.append("В XML нет элементов Event")
        except (ET.ParseError, ValueError) as exc:
            errors.append(f"Некорректный XML: {exc}")
    elif fmt == "windows-csv":
        try:
            dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        for i, record in enumerate(csv.DictReader(StringIO(text), dialect=dialect), 2):
            add(i, parse_windows, record)
    elif fmt == "windows-text":
        for i, block in enumerate(re.split(r"\n\s*\n", text), 1):
            record = {}
            for line in block.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    record[k.strip()] = v.strip()
            add(i, parse_windows, record, block)
    else:
        raise ValueError("Неизвестный формат журнала")
    return events, errors


def decode_log(raw):
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1251")
