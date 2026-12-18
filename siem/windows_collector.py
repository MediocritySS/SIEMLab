import locale
import os
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET
from .events import xml_records

CHANNELS = ("Security", "System", "Application")
MIN_EVENTS = 1
MAX_EVENTS = 5000


class CollectorError(RuntimeError):
    pass


class CollectorPermissionError(CollectorError):
    pass


def validate_request(channel, limit):
    if channel not in CHANNELS:
        raise ValueError("Поддерживаются только локальные журналы Security, System и Application")
    if type(limit) is not int or not MIN_EVENTS <= limit <= MAX_EVENTS:
        raise ValueError(f"Количество событий должно быть целым числом от {MIN_EVENTS} до {MAX_EVENTS}")


def decode_windows_output(raw):
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16").lstrip("\ufeff")
    if len(raw) > 1 and (raw[1] == 0 or raw[0] == 0):
        encoding = "utf-16le" if raw[1] == 0 else "utf-16be"
        return raw.decode(encoding).lstrip("\ufeff")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode(locale.getpreferredencoding(False), errors="replace")


def is_windows():
    return os.name == "nt"


def collect_windows_log(channel="Security", limit=500):
    validate_request(channel, limit)
    if not is_windows():
        raise CollectorError("Автоматическое чтение Windows Event Log доступно только на Windows.")
    executable = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "wevtutil.exe"
    args = [str(executable), "qe", channel, "/rd:true", f"/c:{limit}",
            "/f:xml", "/e:Events", "/uni:true"]
    try:
        proc = subprocess.run(args, capture_output=True, timeout=120, check=False,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired as exc:
        raise CollectorError("Windows не успела выгрузить журнал за 120 секунд. Уменьшите количество событий.") from exc
    except FileNotFoundError as exc:
        raise CollectorError("Системная утилита wevtutil.exe не найдена.") from exc
    except OSError as exc:
        raise CollectorError("Не удалось запустить чтение журнала Windows: "+str(exc)) from exc
    if proc.returncode:
        stderr = decode_windows_output(proc.stderr).strip()
        if (proc.returncode in (5, -2147024891, 2147942405) or
            any(x in stderr.casefold() for x in ("access is denied", "access denied", "отказано в доступе", "0x80070005"))):
            raise CollectorPermissionError(
                f"Windows отказала в доступе к журналу {channel}. Закройте сервер и запустите start.bat от имени администратора, "
                "либо выберите доступный журнал System или Application. Настройки прав не изменены.")
        raise CollectorError(f"Не удалось прочитать журнал {channel} (код {proc.returncode}). "
                             + (stderr[:500] if stderr else "Проверьте доступность журнала в Windows."))
    raw = decode_windows_output(proc.stdout).strip()
    if not raw:
        return []
    try:
        records = list(xml_records(raw))
    except (ET.ParseError, ValueError, UnicodeError) as exc:
        raise CollectorError("Windows вернула некорректный XML. Журнал не импортирован.") from exc
    for record in records:
        record.setdefault("Channel", channel)
    return records
