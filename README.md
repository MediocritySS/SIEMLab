# SIEM Lab

Локальное приложение для анализа журналов безопасности Windows и Linux.

## Возможности

- Импорт журналов в текстовом формате и автоматический сбор событий Windows.
- Нормализация и сохранение событий в SQLite.
- Обнаружение подозрительных событий по правилам и с помощью модели BiLSTM.
- Просмотр, фильтрация и экспорт оповещений.
- Настройка правил корреляции через веб-интерфейс.

## Запуск

Требуется Python 3.10 или новее. В папке проекта выполните:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py serve --open
```

В Linux используйте `.venv/bin/python` вместо `.\.venv\Scripts\python.exe`.
При установленных зависимостях можно запустить `start.bat` в Windows.

Адрес приложения: http://127.0.0.1:8765

Для проверки нажмите «Загрузить примеры» в разделе «Обзор».
Остановка сервера — Ctrl+C.

## Структура проекта

- `siem/` — обработка журналов, правила, модель и API.
- `web/` — веб-интерфейс.
- `samples/` — синтетические примеры журналов.
- `artifacts/` — обученная модель и результаты проверки.
- `tests/` — автоматические тесты.
- `config.json`, `rules.json` — конфигурация и правила.

База `data/siem.sqlite3` создаётся при запуске. Для сбора журнала Security в Windows могут потребоваться права администратора. Ручной импорт поддерживает текстовые форматы, а не бинарные файлы EVTX.

## Проверка

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Веса модели уже включены. Для переобучения используется `train.py`, для оценки — `evaluate.py`.


Справочники событий: [Microsoft Learn](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor), [Windows Security Log Encyclopedia](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/).
