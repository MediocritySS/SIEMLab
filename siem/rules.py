from collections import defaultdict
from datetime import datetime
import re
from .events import EVENT_TYPES
from .model import process_name

FIELDS = {"source", "subject", "ip", "process", "platform", "object", "result", "command"}
SEVERITIES = {"low", "medium", "high"}


def validate_rules(rules):
    if not isinstance(rules, list) or len(rules) > 100:
        raise ValueError("Правила должны быть массивом (до 100 элементов)")
    ids = set()
    for rule in rules:
        if not isinstance(rule, dict):
            raise ValueError("Правило должно быть объектом")
        rid = rule.get("id", "")
        if not isinstance(rid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", rid) or rid in ids:
            raise ValueError("Идентификатор правила должен быть уникальным")
        ids.add(rid)
        if not isinstance(rule.get("name"), str) or not rule["name"].strip():
            raise ValueError("Не задано имя правила")
        if type(rule.get("enabled")) is not bool or rule.get("severity") not in SEVERITIES:
            raise ValueError("Неверный статус или критичность")
        seconds = rule.get("window_seconds")
        if type(seconds) is not int or not 1 <= seconds <= 86400:
            raise ValueError("Временное окно должно быть от 1 до 86400 секунд")
        for field in ("group_by", "required"):
            vals = rule.get(field, [])
            if not isinstance(vals, list) or any(not isinstance(x, str) or x not in FIELDS for x in vals):
                raise ValueError("Недопустимое поле группировки")
        steps = rule.get("steps")
        if not isinstance(steps, list) or not 1 <= len(steps) <= 10:
            raise ValueError("Правилу требуется от 1 до 10 шагов")
        for step in steps:
            if not isinstance(step, dict) or step.get("event_type") not in EVENT_TYPES:
                raise ValueError("Неизвестный тип события")
            if set(step) - {"event_type", "result", "count", "process_in", "command_contains"}:
                raise ValueError("Неизвестное условие шага")
            if type(step.get("count", 1)) is not int or not 1 <= step.get("count", 1) <= 100:
                raise ValueError("Количество событий должно быть от 1 до 100")
            if "result" in step and step["result"] not in ("success", "failure", "unknown"):
                raise ValueError("Неизвестный результат")
            for key in ("process_in", "command_contains"):
                if key in step and (not isinstance(step[key], list) or not step[key] or
                                   any(not isinstance(v, str) or not v.strip() for v in step[key])):
                    raise ValueError("Условие должно содержать непустой список строк")
    return rules


def value(e, key):
    return str(getattr(e, key, e.attributes.get(key, "-")) or "-").casefold()


def matches(e, step):
    if e.event_type != step["event_type"] or step.get("result", e.result) != e.result:
        return False
    if "process_in" in step and process_name(e.attributes.get("process")) not in {
        process_name(x) for x in step["process_in"]
    }:
        return False
    if "command_contains" in step and not any(x.casefold() in value(e, "command")
                                              for x in step["command_contains"]):
        return False
    return True


def detect(events, rules):
    for rule in rules:
        if not rule["enabled"]:
            continue
        groups = defaultdict(list)
        for e in events:
            if any(value(e, k) in ("", "-", "::", "0.0.0.0") for k in rule.get("required", [])):
                continue
            group = tuple(value(e, k) for k in dict.fromkeys(["source"]+rule.get("group_by", [])))
            groups[group].append(e)
        expanded = [s for step in rule["steps"] for s in [step]*step.get("count", 1)]
        for stream in groups.values():
            times = [datetime.fromisoformat(e.timestamp).timestamp() for e in stream]
            last_end = -1
            for end, e in enumerate(stream):
                if end <= last_end or not matches(e, expanded[-1]):
                    continue
                selected = [end]
                cursor = end-1
                for step in reversed(expanded[:-1]):
                    while cursor > last_end and times[end]-times[cursor] <= rule["window_seconds"]:
                        if matches(stream[cursor], step):
                            selected.append(cursor)
                            cursor -= 1
                            break
                        cursor -= 1
                    else:
                        break
                if len(selected) != len(expanded):
                    continue
                evidence = [stream[i] for i in reversed(selected)]
                last_end = end
                yield {
                    "detector": "rule", "rule_id": rule["id"], "title": rule["name"],
                    "description": rule.get("description", ""), "severity": rule["severity"],
                    "source": e.source, "start": evidence[0].timestamp, "end": e.timestamp,
                    "probability": None, "event_ids": [x.id for x in evidence], "attention": {},
                    "windows_count": 1
                }
