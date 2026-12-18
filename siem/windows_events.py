WINDOWS_NORMALIZER_VERSION = 2

AUDIT_SUCCESS = 0x0020000000000000
AUDIT_FAILURE = 0x0010000000000000

SECURITY_EVENTS = {
    1100: ("audit_policy", "Остановка службы журнала событий", "unknown"),
    1101: ("audit_policy", "Потеря событий аудита", "unknown"),
    1102: ("log_clear", "Очистка журнала безопасности", "success"),
    1104: ("audit_policy", "Журнал безопасности заполнен", "unknown"),
    1105: ("audit_policy", "Автоматическое резервирование журнала", "unknown"),
    1108: ("audit_policy", "Ошибка обработки события журнала", "failure"),
    4608: ("system", "Запуск Windows", "success"),
    4609: ("system", "Завершение работы Windows", "success"),
    4610: ("auth_attempt", "Загрузка пакета аутентификации", "success"),
    4611: ("auth_attempt", "Регистрация доверенного процесса входа", "success"),
    4614: ("system", "Загрузка пакета уведомлений SAM", "success"),
    4616: ("system", "Изменение системного времени", "success"),
    4622: ("auth_attempt", "Загрузка пакета безопасности", "success"),
    4624: ("auth_success", "Успешный вход в систему", "success"),
    4625: ("auth_failure", "Неудачный вход в систему", "failure"),
    4627: ("group_query", "Сведения о членстве в группах при входе", "success"),
    4634: ("session", "Завершение сеанса входа", "success"),
    4647: ("session", "Выход пользователя из системы", "success"),
    4648: ("auth_attempt", "Попытка входа с явно указанными учётными данными", "unknown"),
    4649: ("auth_failure", "Обнаружена повторная передача данных аутентификации", "failure"),
    4656: ("object_access", "Запрос дескриптора объекта", "unknown"),
    4657: ("registry", "Изменение значения реестра", "success"),
    4658: ("object_access", "Закрытие дескриптора объекта", "success"),
    4659: ("object_access", "Запрос дескриптора для удаления объекта", "unknown"),
    4660: ("object_access", "Удаление объекта", "success"),
    4661: ("object_access", "Запрос дескриптора объекта SAM или AD", "unknown"),
    4662: ("object_access", "Операция над объектом каталога", "unknown"),
    4663: ("file_access", "Доступ к объекту", "success"),
    4670: ("permissions", "Изменение разрешений объекта", "success"),
    4672: ("privilege", "Назначение специальных привилегий при входе", "success"),
    4673: ("privilege", "Вызов привилегированной службы", "unknown"),
    4674: ("privilege", "Операция над привилегированным объектом", "unknown"),
    4688: ("process", "Создание процесса", "success"),
    4689: ("process_exit", "Завершение процесса", "success"),
    4697: ("service", "Установка службы", "success"),
    4698: ("scheduled_task", "Создание запланированной задачи", "success"),
    4699: ("scheduled_task", "Удаление запланированной задачи", "success"),
    4700: ("scheduled_task", "Включение запланированной задачи", "success"),
    4701: ("scheduled_task", "Отключение запланированной задачи", "success"),
    4702: ("scheduled_task", "Изменение запланированной задачи", "success"),
    4703: ("privilege", "Изменение привилегий токена", "success"),
    4704: ("permissions", "Назначение пользовательского права", "success"),
    4705: ("permissions", "Удаление пользовательского права", "success"),
    4719: ("audit_policy", "Изменение политики системного аудита", "success"),
    4720: ("account_management", "Создание учётной записи", "success"),
    4722: ("account_management", "Включение учётной записи", "success"),
    4723: ("account_management", "Попытка изменения пароля", "unknown"),
    4724: ("account_management", "Попытка сброса пароля", "unknown"),
    4725: ("account_management", "Отключение учётной записи", "success"),
    4726: ("account_management", "Удаление учётной записи", "success"),
    4727: ("group_management", "Создание глобальной группы безопасности", "success"),
    4728: ("group_management", "Добавление участника глобальной группы", "success"),
    4729: ("group_management", "Удаление участника глобальной группы", "success"),
    4730: ("group_management", "Удаление глобальной группы безопасности", "success"),
    4731: ("group_management", "Создание локальной группы безопасности", "success"),
    4732: ("group_management", "Добавление участника локальной группы", "success"),
    4733: ("group_management", "Удаление участника локальной группы", "success"),
    4734: ("group_management", "Удаление локальной группы безопасности", "success"),
    4735: ("group_management", "Изменение локальной группы безопасности", "success"),
    4737: ("group_management", "Изменение глобальной группы безопасности", "success"),
    4738: ("account_management", "Изменение учётной записи", "success"),
    4739: ("account_management", "Изменение политики домена", "success"),
    4740: ("account_management", "Блокировка учётной записи", "success"),
    4741: ("account_management", "Создание учётной записи компьютера", "success"),
    4742: ("account_management", "Изменение учётной записи компьютера", "success"),
    4743: ("account_management", "Удаление учётной записи компьютера", "success"),
    4754: ("group_management", "Создание универсальной группы безопасности", "success"),
    4755: ("group_management", "Изменение универсальной группы безопасности", "success"),
    4756: ("group_management", "Добавление участника универсальной группы", "success"),
    4757: ("group_management", "Удаление участника универсальной группы", "success"),
    4758: ("group_management", "Удаление универсальной группы безопасности", "success"),
    4764: ("group_management", "Изменение типа группы", "success"),
    4767: ("account_management", "Разблокировка учётной записи", "success"),
    4768: ("auth_attempt", "Запрос билета Kerberos TGT", "unknown"),
    4769: ("auth_attempt", "Запрос служебного билета Kerberos", "unknown"),
    4770: ("auth_attempt", "Обновление служебного билета Kerberos", "success"),
    4771: ("auth_failure", "Ошибка предварительной аутентификации Kerberos", "failure"),
    4772: ("auth_failure", "Ошибка запроса билета Kerberos", "failure"),
    4776: ("auth_attempt", "Проверка учётных данных", "unknown"),
    4778: ("session", "Повторное подключение к сеансу", "success"),
    4779: ("session", "Отключение от сеанса", "success"),
    4781: ("account_management", "Переименование учётной записи", "success"),
    4797: ("account_management", "Проверка наличия пустого пароля", "unknown"),
    4798: ("group_query", "Просмотр локальных групп пользователя", "success"),
    4799: ("group_query", "Просмотр участников локальной группы безопасности", "success"),
    4800: ("session", "Блокировка рабочей станции", "success"),
    4801: ("session", "Разблокировка рабочей станции", "success"),
    4802: ("session", "Запуск экранной заставки", "success"),
    4803: ("session", "Завершение экранной заставки", "success"),
    4902: ("audit_policy", "Создание таблицы политики аудита для пользователя", "success"),
    4904: ("audit_policy", "Регистрация источника событий безопасности", "success"),
    4905: ("audit_policy", "Отмена регистрации источника событий безопасности", "success"),
    4907: ("audit_policy", "Изменение параметров аудита объекта", "success"),
    4946: ("network", "Добавление правила брандмауэра", "success"),
    4947: ("network", "Изменение правила брандмауэра", "success"),
    4948: ("network", "Удаление правила брандмауэра", "success"),
    5140: ("file_access", "Доступ к общему сетевому ресурсу", "unknown"),
    5142: ("file_access", "Добавление общего сетевого ресурса", "success"),
    5143: ("file_access", "Изменение общего сетевого ресурса", "success"),
    5144: ("file_access", "Удаление общего сетевого ресурса", "success"),
    5145: ("file_access", "Проверка доступа к общему сетевому ресурсу", "unknown"),
    5152: ("network", "Блокировка сетевого пакета", "failure"),
    5154: ("network", "Разрешение прослушивания сетевого порта", "success"),
    5155: ("network", "Блокировка прослушивания сетевого порта", "failure"),
    5156: ("network", "Разрешение сетевого соединения", "success"),
    5157: ("network", "Блокировка сетевого соединения", "failure"),
    5158: ("network", "Разрешение привязки к локальному порту", "success"),
    5159: ("network", "Блокировка привязки к локальному порту", "failure"),
    5379: ("credential_access", "Чтение учётных данных диспетчера Windows", "success"),
    5382: ("credential_access", "Чтение учётных данных из хранилища Windows", "success"),
    6416: ("device", "Обнаружение внешнего устройства", "success"),
    6423: ("device", "Запрет установки устройства", "unknown"),
}

CORE_EVENT_TYPES = frozenset(("auth_success", "auth_failure", "privilege", "process",
                              "file_access", "network", "log_clear", "other"))


def classify_windows(code, channel, provider, keywords):
    security = channel.casefold() == "security"
    provider = provider.casefold()
    known_provider = provider in ("-", "", "microsoft-windows-security-auditing")
    eventlog_provider = provider == "microsoft-windows-eventlog" and code in (
        1100, 1101, 1102, 1104, 1105, 1108)
    info = SECURITY_EVENTS.get(code) if security and (known_provider or eventlog_provider) else None
    kind, title, result = info or ("other", f"Событие Windows №{code}", "unknown")
    result_source = "event_id" if result != "unknown" else "unknown"
    try:
        bits = int(keywords, 0) if isinstance(keywords, str) else int(keywords or 0)
    except (TypeError, ValueError):
        pieces = str(keywords).casefold()
        bits = (AUDIT_SUCCESS if any(x in pieces for x in ("audit success", "success audit", "аудит успеха", "успешный аудит")) else 0)
        bits |= (AUDIT_FAILURE if any(x in pieces for x in ("audit failure", "failure audit", "аудит отказа", "неудачный аудит")) else 0)
    success, failure = bool(bits & AUDIT_SUCCESS), bool(bits & AUDIT_FAILURE)
    if success != failure:
        result = "success" if success else "failure"
        result_source = "audit_keywords"
    elif success and failure:
        result = "unknown"
        result_source = "conflicting_audit_keywords"
    return kind, title, result, result_source
