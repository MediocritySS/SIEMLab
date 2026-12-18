import argparse
import json
import sys
from pathlib import Path
from siem.service import SIEM
from siem.events import decode_log
from siem.api import serve


def main():
    parser = argparse.ArgumentParser(description="SIEM Lab — анализ локальных журналов ОС")
    parser.add_argument("--db", help="Путь к альтернативной базе SQLite")
    sub = parser.add_subparsers(dest="action")
    p = sub.add_parser("serve",help="Запустить веб-интерфейс")
    p.add_argument("--port",type=int)
    p.add_argument("--open",action="store_true",help="Открыть браузер после запуска")
    p = sub.add_parser("import",help="Импорт из файла или stdin (укажите -)")
    p.add_argument("file")
    p.add_argument("--format",default="auto",choices=["auto","linux","windows-json","windows-xml","windows-csv","windows-text"])
    p.add_argument("--year",type=int)
    sub.add_parser("demo",help="Загрузить учебные журналы")
    sub.add_parser("stats",help="Статистика хранилища")
    sub.add_parser("correlate",help="Пересчитать оповещения")
    p = sub.add_parser("alerts",help="Вывести оповещения")
    p.add_argument("--limit",type=int,default=100)
    p = sub.add_parser("export",help="Экспорт одного оповещения с исходными событиями")
    p.add_argument("id",type=int)
    p.add_argument("--out",required=True)
    args = parser.parse_args()
    s = SIEM(db_path=args.db)
    if args.action in (None,"serve"):
        try:
            serve(s,getattr(args,"port",None) or s.config["port"],getattr(args,"open",False))
        except KeyboardInterrupt:
            print("\nСервер остановлен.")
        return
    if args.action == "import":
        raw = sys.stdin.buffer.read() if args.file == "-" else Path(args.file).read_bytes()
        result = s.import_text(decode_log(raw),args.format,args.year)
    elif args.action == "demo":
        result = s.load_demo()
    elif args.action == "stats":
        result = s.stats()
    elif args.action == "correlate":
        result = s.recalculate()
    elif args.action == "alerts":
        result = s.listing("alerts",{"limit":args.limit})
    else:
        result = s.alert(args.id)
        if result is None:
            parser.error("Оповещение не найдено")
        Path(args.out).write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf-8")
        result = {"exported":args.out}
    print(json.dumps(result,ensure_ascii=False,indent=2))


if __name__ == "__main__":
    main()
