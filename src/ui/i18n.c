/* --------------------------------------------------------------------------
 *  RU/EN string table (TZ 4.1: "Кириллица и латиница").
 *
 *  Two tables are kept here:
 *    * mw_str()  - the frozen mw_str_id_t contract of i18n.h;
 *    * mw_strx() - the extended table declared in screen_common.h, because the
 *                  frozen enum cannot grow but the screens need more strings.
 *
 *  Both are plain const arrays of pointers to string literals, so they stay in
 *  flash (.rodata) and cost nothing but the pointer table in RAM-less builds.
 *  Entries that carry printf conversions are used with
 *  lv_label_set_text_fmt(); the RU and EN forms MUST keep the same conversions
 *  in the same order.
 *
 *  Every user-visible character is either ASCII (0x20..0x7E), Cyrillic
 *  (0x410..0x44F plus Ё 0x401 / ё 0x451) or an LVGL symbol glyph added by the
 *  screens themselves - see docs/ui_screens.md for the font converter ranges.
 * -------------------------------------------------------------------------- */
#include "i18n.h"

#define MW_UI_STRINGS_ONLY 1
#include "screen_common.h"

/* The default follows the compiled-in font coverage (see i18n.h): without a
 * Cyrillic face the Russian table would render as boxes, so a stock build
 * starts in English. The user can still switch in Settings.                */
static mw_lang_t s_lang = MW_UI_DEFAULT_LANG;

/* ------------------------------------------------------------------ */
/* Frozen table (i18n.h)                                              */
/* ------------------------------------------------------------------ */
static const char* const S_RU[STR_COUNT] = {
    [STR_MAIN_SIGN_TX]            = "Подписать транзакцию",
    [STR_MAIN_SYNC_KI]            = "Синхронизировать key images",
    [STR_MAIN_WALLETS]            = "Кошельки",
    [STR_MAIN_SETTINGS]           = "Настройки",

    [STR_WALLET_LIST]             = "Список кошельков",
    [STR_WALLET_CREATE]           = "Создать кошелёк",
    [STR_WALLET_IMPORT]           = "Импортировать кошелёк",
    [STR_WALLET_DELETE]           = "Удалить кошелёк",

    [STR_CONFIRM]                 = "Подтвердить",
    [STR_CANCEL]                  = "Отмена",
    [STR_BACK]                    = "Назад",
    [STR_CLEAR]                   = "Очистить",
    [STR_NEXT]                    = "Далее",
    [STR_DONE]                    = "Готово",

    [STR_SEED_TYPE]               = "Формат seed-фразы",
    [STR_SEED_LEGACY25]           = "Monero legacy, 25 слов",
    [STR_SEED_POLYSEED16]         = "Polyseed, 16 слов",

    [STR_ENTROPY_TRNG]            = "Аппаратный ГСЧ (TRNG)",
    [STR_ENTROPY_DICE]            = "Кубики (d6)",
    [STR_DICE_PROMPT]             = "Бросьте кубик и нажмите выпавшее число",

    [STR_PASSPHRASE]              = "Passphrase",
    [STR_PASSPHRASE_REPEAT]       = "Повторите passphrase",
    [STR_PASSPHRASE_NONE]         = "Без passphrase",
    [STR_PASSPHRASE_NONE_CONFIRM] = "Продолжить без passphrase?\n"
                                    "Кошелёк можно будет восстановить\n"
                                    "только с пустым passphrase.",
    [STR_PASSPHRASE_MISMATCH]     = "Passphrase не совпадают.\nПовторите ввод.",

    [STR_WORD_OF]                 = "Слово %d из %d",
    [STR_PREFIX]                  = "Префикс",
    [STR_CHECKSUM_FAIL]           = "Неверная контрольная сумма seed-фразы",
    [STR_RESTORE_HEIGHT]          = "Restore height",

    [STR_TX_AMOUNT]               = "Сумма",
    [STR_TX_FEE]                  = "Комиссия",
    [STR_TX_TO]                   = "Получатель",
    [STR_TX_INPUTS]               = "Входов",
    [STR_TX_OUTPUTS]              = "Выходов",
    [STR_TX_SIGN]                 = "Подписать",
    [STR_SIGNING]                 = "Подпись транзакции...",

    [STR_KI_SYNC]                 = "Синхронизация key images",
    [STR_KI_RECORDS]              = "Записей",
    [STR_SAVE]                    = "Сохранить",

    [STR_SETTINGS_USB]            = "Режим USB",
    [STR_SETTINGS_KEYBOARD]       = "Тип клавиатуры",
    [STR_SETTINGS_BRIGHTNESS]     = "Яркость",
    [STR_SETTINGS_AUTOLOCK]       = "Автоблокировка",
    [STR_SETTINGS_CALIBRATE]      = "Калибровка сенсора",
    [STR_SETTINGS_FORMAT_SD]      = "Форматировать SD",
    [STR_SETTINGS_RESET]          = "Сброс устройства",
    [STR_RESET_CONFIRM]           = "Стереть все кошельки и настройки?\n"
                                    "Действие необратимо.",

    [STR_ERR_GENERIC]             = "Ошибка",
    [STR_NO_SD]                   = "SD-карта не найдена",
    [STR_NO_FILE]                 = "Файл не найден",
    [STR_SUCCESS]                 = "Готово",
    [STR_VERIFY_SEED]             = "Проверка seed-фразы",
};

static const char* const S_EN[STR_COUNT] = {
    [STR_MAIN_SIGN_TX]            = "Sign transaction",
    [STR_MAIN_SYNC_KI]            = "Sync key images",
    [STR_MAIN_WALLETS]            = "Wallets",
    [STR_MAIN_SETTINGS]           = "Settings",

    [STR_WALLET_LIST]             = "Wallet list",
    [STR_WALLET_CREATE]           = "Create wallet",
    [STR_WALLET_IMPORT]           = "Import wallet",
    [STR_WALLET_DELETE]           = "Delete wallet",

    [STR_CONFIRM]                 = "Confirm",
    [STR_CANCEL]                  = "Cancel",
    [STR_BACK]                    = "Back",
    [STR_CLEAR]                   = "Clear",
    [STR_NEXT]                    = "Next",
    [STR_DONE]                    = "Done",

    [STR_SEED_TYPE]               = "Seed format",
    [STR_SEED_LEGACY25]           = "Monero legacy, 25 words",
    [STR_SEED_POLYSEED16]         = "Polyseed, 16 words",

    [STR_ENTROPY_TRNG]            = "Hardware RNG (TRNG)",
    [STR_ENTROPY_DICE]            = "Dice (d6)",
    [STR_DICE_PROMPT]             = "Roll the die and tap the result",

    [STR_PASSPHRASE]              = "Passphrase",
    [STR_PASSPHRASE_REPEAT]       = "Repeat passphrase",
    [STR_PASSPHRASE_NONE]         = "No passphrase",
    [STR_PASSPHRASE_NONE_CONFIRM] = "Continue without a passphrase?\n"
                                    "The wallet will only be recoverable\n"
                                    "with an empty passphrase.",
    [STR_PASSPHRASE_MISMATCH]     = "Passphrases do not match.\nTry again.",

    [STR_WORD_OF]                 = "Word %d of %d",
    [STR_PREFIX]                  = "Prefix",
    [STR_CHECKSUM_FAIL]           = "Seed phrase checksum failed",
    [STR_RESTORE_HEIGHT]          = "Restore height",

    [STR_TX_AMOUNT]               = "Amount",
    [STR_TX_FEE]                  = "Fee",
    [STR_TX_TO]                   = "To",
    [STR_TX_INPUTS]               = "Inputs",
    [STR_TX_OUTPUTS]              = "Outputs",
    [STR_TX_SIGN]                 = "Sign",
    [STR_SIGNING]                 = "Signing transaction...",

    [STR_KI_SYNC]                 = "Key image sync",
    [STR_KI_RECORDS]              = "Records",
    [STR_SAVE]                    = "Save",

    [STR_SETTINGS_USB]            = "USB mode",
    [STR_SETTINGS_KEYBOARD]       = "Keyboard type",
    [STR_SETTINGS_BRIGHTNESS]     = "Brightness",
    [STR_SETTINGS_AUTOLOCK]       = "Auto-lock",
    [STR_SETTINGS_CALIBRATE]      = "Touch calibration",
    [STR_SETTINGS_FORMAT_SD]      = "Format SD",
    [STR_SETTINGS_RESET]          = "Device reset",
    [STR_RESET_CONFIRM]           = "Erase every wallet and setting?\n"
                                    "This cannot be undone.",

    [STR_ERR_GENERIC]             = "Error",
    [STR_NO_SD]                   = "No SD card",
    [STR_NO_FILE]                 = "File not found",
    [STR_SUCCESS]                 = "Success",
    [STR_VERIFY_SEED]             = "Verify seed phrase",
};

/* ------------------------------------------------------------------ */
/* Extended table (screen_common.h)                                   */
/* ------------------------------------------------------------------ */
static const char* const X_RU[XSTR_COUNT] = {
    [XSTR_APP_NAME]          = "Monero Cold Wallet",
    [XSTR_VERSION]           = "Версия",
    [XSTR_BOOT]              = "Загрузка...",
    [XSTR_LOCKED]            = "Устройство заблокировано",
    [XSTR_YES]               = "Да",
    [XSTR_NO]                = "Нет",
    [XSTR_OK]                = "ОК",
    [XSTR_CLOSE]             = "Закрыть",
    [XSTR_MENU]              = "Меню",
    [XSTR_PROCESSING]        = "Обработка...",
    [XSTR_ABORTED]           = "Операция отменена",
    [XSTR_UNSUPPORTED]       = "Не поддерживается на этой плате",

    [XSTR_WALLET_ACTIVE]     = "Активный кошелёк",
    [XSTR_WALLET_NONE]       = "Кошелёк не выбран",
    [XSTR_WALLET_EMPTY]      = "Кошельков пока нет",
    [XSTR_WALLET_NAME]       = "Имя кошелька",
    [XSTR_WALLET_DELETE_Q]   = "Удалить кошелёк\n\"%s\"?\nSeed будет стёрт безвозвратно.",
    [XSTR_WALLET_DELETED]    = "Кошелёк удалён",
    [XSTR_WALLET_CREATED]    = "Кошелёк создан",
    [XSTR_WALLET_FULL]       = "Достигнут предел в 10 кошельков",
    [XSTR_WALLET_UNLOCK]     = "Разблокировка кошелька",
    [XSTR_WALLET_SELECTED]   = "Кошелёк выбран",

    [XSTR_CREATE_TITLE]      = "Новый кошелёк",
    [XSTR_IMPORT_TITLE]      = "Импорт кошелька",
    [XSTR_SEED_SOURCE_TITLE] = "Источник энтропии",
    [XSTR_ENTROPY_SOURCE]    = "Выберите источник энтропии",
    [XSTR_DICE_ROLLS]        = "Бросков: %d из %d",
    [XSTR_DICE_UNDO]         = "Отменить бросок",
    [XSTR_DICE_BITS]         = "~%d бит энтропии",
    [XSTR_DICE_NEED_MORE]    = "Нужно не менее %d бросков",

    [XSTR_SEED_WRITE_DOWN]   = "Запишите seed-фразу на бумаге.\n"
                               "Никогда не фотографируйте её.",
    [XSTR_SEED_WRITTEN_Q]    = "Seed-фраза записана?\n"
                               "Дальше устройство попросит\nввести несколько слов.",
    [XSTR_SEED_PAGE]         = "Слова %d-%d из %d",
    [XSTR_VERIFY_PROMPT]     = "Введите слово %d",
    [XSTR_VERIFY_FAIL]       = "Слово не совпадает.\nПроверьте запись.",
    [XSTR_VERIFY_OK]         = "Seed-фраза подтверждена",
    [XSTR_SEED_WORD_BAD]     = "Слово %d отсутствует в словаре",

    [XSTR_PASSPHRASE_ENTER]  = "Ввести passphrase",
    [XSTR_PASSPHRASE_HINT]   = "Passphrase запрашивается всегда.\n"
                               "Он не сохраняется на устройстве.",
    [XSTR_PASSPHRASE_EMPTY_Q]= "Вы уверены, что хотите\nпустой passphrase?",
    [XSTR_PASSPHRASE_OK]     = "Passphrase принят",

    [XSTR_ADDRESS]           = "Адрес",
    [XSTR_SHOW_QR]           = "Показать QR",
    [XSTR_RESTORE_HEIGHT_HINT] = "Введите высоту блока (0 - с начала)",

    [XSTR_CHANNEL]           = "Канал обмена",
    [XSTR_CHANNEL_SD]        = "SD-карта",
    [XSTR_CHANNEL_QR]        = "QR-код",
    [XSTR_WAITING_FILE]      = "Ожидание файла...",

    [XSTR_TX_CHANGE]         = "Сдача",
    [XSTR_TX_TOTAL]          = "Всего к отправке",
    [XSTR_TX_FULL_ADDR]      = "Полный адрес",
    [XSTR_TX_UNLOCK_TIME]    = "Блокировка до",
    [XSTR_TX_SIGNED]         = "Транзакция подписана",
    [XSTR_TX_BALANCE_FAIL]   = "Баланс не сходится:\nвходы != выходы + комиссия",
    [XSTR_TX_RECIPIENT]      = "Получатель %d из %d",

    [XSTR_KI_PROCESSED]      = "Обработано: %d из %d",
    [XSTR_KI_ERRORS]         = "Ошибок: %d",

    [XSTR_QR_PART]           = "Часть %d из %d",
    [XSTR_QR_PAUSE]          = "Пауза",
    [XSTR_QR_RESUME]         = "Продолжить",
    [XSTR_SCAN_TITLE]        = "Сканирование QR",
    [XSTR_SCAN_HINT]         = "Наведите камеру на QR-код",
    [XSTR_NO_CAMERA]         = "Камера не подключена",
    [XSTR_NO_QRCODE]         = "Модуль QR не собран в прошивке",

    [XSTR_KB_FULL]           = "Полная",
    [XSTR_KB_SCROLL]         = "Прокручиваемая",
    [XSTR_LETTERS]           = "абв",
    [XSTR_SHIFT]             = "Регистр",
    [XSTR_DIGITS]            = "123",
    [XSTR_SYMBOLS]           = "#+=",
    [XSTR_SPACE]             = "Пробел",

    [XSTR_SETTINGS_LANG]     = "Язык",
    [XSTR_SETTINGS_NETWORK]  = "Сеть новых кошельков",
    [XSTR_SETTINGS_ABOUT]    = "Об устройстве",
    [XSTR_SETTINGS_SAVED]    = "Настройки сохранены",
    [XSTR_FORMAT_SD_Q]       = "Отформатировать SD-карту?\nВсе файлы будут стёрты.",
    [XSTR_CALIB_PROMPT]      = "Нажмите на метку в углу экрана",
    [XSTR_CALIB_DONE]        = "Калибровка завершена",
    [XSTR_MINUTES]           = "%d мин",
    [XSTR_NET_MAIN]          = "Mainnet",
    [XSTR_NET_TEST]          = "Testnet",
    [XSTR_NET_STAGE]         = "Stagenet",
    [XSTR_LANG_RU]           = "Русский",
    [XSTR_LANG_EN]           = "English",
    [XSTR_EFUSE_MISSING]     = "HMAC-ключ eFuse не запрограммирован.\n"
                               "Seed не защищён аппаратно.",

    [XSTR_EFUSE_PROVISION]   = "Запрограммировать ключ eFuse",
    [XSTR_EFUSE_WARN1]       = "В eFuse BLOCK_KEY%d будет записан\n"
                               "случайный 256-битный HMAC-ключ,\n"
                               "после чего чтение блока будет\n"
                               "НАВСЕГДА запрещено.\n"
                               "Биты eFuse нельзя вернуть обратно:\n"
                               "ключ нельзя прочитать, изменить\n"
                               "или стереть - только заменой чипа.\n"
                               "Без этого ключа кошельки на этом\n"
                               "устройстве восстанавливаются только\n"
                               "из seed-фразы на бумаге.",
    [XSTR_EFUSE_WARN2]       = "Операция необратима и выполняется\n"
                               "один раз. Прожечь ключ сейчас?",
    [XSTR_EFUSE_DONE]        = "Ключ eFuse запрограммирован",
    [XSTR_EFUSE_NEEDED]      = "Кошелёк нельзя создать, пока не\n"
                               "запрограммирован ключ eFuse.\n"
                               "Сделать это сейчас?",
    [XSTR_EFUSE_FIRST]       = "Первый запуск. Устройство хранит\n"
                               "кошельки под секретным ключом,\n"
                               "записанным в сам чип (eFuse).\n"
                               "Без этого ключа оно не работает.",
    [XSTR_EFUSE_NO_BLOCK]    = "Нет свободного блока ключа eFuse:\n%s\n"
                               "Устройство не может защитить\n"
                               "кошельки и работать не будет.",
    [XSTR_EFUSE_BLOCKS]      = "Блоки ключей eFuse",
    [XSTR_EFUSE_BLOCKS_HINT] = "* ключ кошельков; R = чтение запрещено",

    [XSTR_TX_MULTI]          = "Набор содержит несколько транзакций.\n"
                               "Разбейте перевод на отдельные\n"
                               "операции в кошельке.",
    [XSTR_KI_FAIL_ITEM]      = "запись #%d: %s",
    [XSTR_INPUT_LIMIT]       = "Достигнут предел длины",
    [XSTR_SEED_FIX_WORD]     = "Проверьте слово %d",

    [XSTR_IMPORT_KEYS]       = "Ввод spend/view key",
    [XSTR_KEY_SPEND_SEC]     = "Секретный spend key (hex, 64)\n"
                               "пусто - только просмотр",
    [XSTR_KEY_VIEW_SEC]      = "Секретный view key (hex, 64)",
    [XSTR_KEY_SPEND_PUB]     = "Публичный spend key (hex, 64)",
    [XSTR_KEY_HEX_BAD]       = "Нужно 64 hex-символа\n"
                               "и корректное значение ключа",
    [XSTR_KEY_VIEW_ONLY]     = "Кошелёк только для просмотра:\n"
                               "подпись и key images недоступны.",

    [XSTR_CHANNEL_LINK]      = "USB (программа на ПК)",
    [XSTR_LINK_WAIT_HINT]    = "Отправьте файл программой на ПК",
    [XSTR_LINK_READY]        = "Файл готов.\n"
                               "Заберите его программой на ПК.",

    [XSTR_KB_LAYOUT]         = "Раскладка",
    [XSTR_KB_QWERTY]         = "QWERTY",
    [XSTR_KB_ABC]            = "ABC",
    [XSTR_WORD_START]        = "Начало слова",
    [XSTR_INPUT]             = "Ввод",

    [XSTR_DEBUG_LOG]         = "Отладочный лог",
    [XSTR_ON]                = "Вкл",
    [XSTR_OFF]               = "Выкл",

    [XSTR_CODE_TITLE]        = "Подтверждение",
    [XSTR_CODE_PROMPT]       = "Для подтверждения введите число:\n\n%s",
    [XSTR_CODE_ENTER]        = "Введите число %s",
    [XSTR_CODE_WRONG]        = "Число не совпало. Действие отменено.",

    [XSTR_PW_TITLE]          = "Пароль аккаунта",
    [XSTR_PW_SET_HINT]       = "Задайте пароль аккаунта.\n"
                               "Он запрашивается при каждом включении\n"
                               "и вместе с ключом eFuse шифрует seed.",
    [XSTR_PW_ENTER]          = "Введите пароль аккаунта",
    [XSTR_PW_REPEAT]         = "Повторите пароль",
    [XSTR_PW_MISMATCH]       = "Пароли не совпадают",
    [XSTR_PW_WRONG]          = "Неверный пароль (попытка %d)",
    [XSTR_PW_LOCKED]         = "Слишком много попыток.\nПодождите %s.",
    [XSTR_PW_RULES]          = "Пароль: от 8 до 64 символов",
    [XSTR_PW_CHANGE]         = "Сменить пароль аккаунта",
    [XSTR_PW_OLD]            = "Текущий пароль",
    [XSTR_PW_NEW]            = "Новый пароль",
    [XSTR_PW_CHANGED]        = "Пароль изменён,\nкошельки перешифрованы",
    [XSTR_PW_REQUIRED]       = "Сначала задайте пароль аккаунта",

    [XSTR_WL_SET_ACTIVE]     = "Сделать активным",
    [XSTR_WL_SHOW_ADDR]      = "Показать адрес",
    [XSTR_WL_SHOW_VIEWKEY]   = "Показать private view key",
    [XSTR_VIEWKEY_TITLE]     = "Private view key",
    [XSTR_VIEWKEY_WARN]      = "Private view key раскрывает все\n"
                               "входящие транзакции кошелька.\n"
                               "Показать его на экране?",

    [XSTR_GAME_TITLE]        = "Сапёр",
    [XSTR_GAME_WON]          = "Победа!",
    [XSTR_GAME_LOST]         = "Бум!",
    [XSTR_GAME_MINES]        = "Мин: %d",
    [XSTR_MAIN_LOCK]         = "Заблокировать",
    [XSTR_WL_ADDR_TEXT]      = "Адрес",
    [XSTR_WL_ADDR_QR]        = "Адрес (QR)",
    [XSTR_WL_VK_TEXT]        = "Private view key",
    [XSTR_WL_VK_QR]          = "Private view key (QR)",
    [XSTR_WL_RENAME]         = "Переименовать",
    [XSTR_WL_RENAMED]        = "Кошелёк переименован",
    [XSTR_WL_CLOSE]          = "Закрыть кошелёк",
    [XSTR_WL_VARIANT_BASE]   = "Без passphrase",
    [XSTR_WL_VARIANT_PP]     = "С passphrase",
    [XSTR_WL_READY]          = "Готов к приёму файлов с ПК",
    [XSTR_WL_NO_LINK]        = "ПК не подключён",
    [XSTR_WL_PP_MARK]        = "* - кошелёк с passphrase",
    [XSTR_PP_OPEN_HINT]      = "Введите passphrase.\n"
                               "Пустое поле откроет кошелёк\n"
                               "без passphrase.",
    [XSTR_PP_WRONG]          = "Неверная passphrase",
    [XSTR_PP_UNVERIFIED]     = "Кошелёк создан старой прошивкой:\n"
                               "passphrase проверить нельзя.\n"
                               "Сверьте адрес с Feather.",
    [XSTR_FILE_ERROR]        = "Файл отклонён",
    [XSTR_KI_REFUSED]        = "Экспорт key images невозможен",
    [XSTR_KI_CONFIRM]        = "Сгенерировать key images\n"
                               "для %u выходов?\n"
                               "(уже известны устройству: %u)",
    [XSTR_KI_DONE]           = "Key images (%u) отправлены на ПК",
    [XSTR_TX_REFUSED]        = "Транзакция не может быть подписана",
    [XSTR_TX_SPENT_WARN]     = "Внимание: входов уже потрачено\n"
                               "ранее подписанной транзакцией: %u.\n"
                               "Если та транзакция отправлена в сеть,\n"
                               "эта будет отклонена.",
    [XSTR_TX_OF]             = "Транзакция %u из %u",
    [XSTR_TX_DONE]           = "Подписанная транзакция\n"
                               "отправлена на ПК",
    [XSTR_REQ_ADDR_Q]        = "ПК запрашивает адрес кошелька.\n"
                               "Отправить?",
    [XSTR_REQ_VK_Q]          = "ПК запрашивает данные для\n"
                               "view-only кошелька: адрес и\n"
                               "PRIVATE VIEW KEY. С ними ПК увидит\n"
                               "все входящие платежи.",
    [XSTR_REQ_SENT]          = "Данные отправлены на ПК",
    [XSTR_REQ_DENIED]        = "Запрос отклонён",
    // v5:change RU
    [XSTR_TX_CHANGE_ROW]     = "Сдача -> этот кошелек %u/%u",
    [XSTR_TX_CHANGE_NONE]    = "нет",
    [XSTR_TX_CHANGE_ADDR]    = "Адрес сдачи",
    [XSTR_TX_OWNED_BY]       = "Принадлежит этому кошельку:\nсчет %u, индекс %u",
    [XSTR_TX_OWN_MARK]       = "этот кошелек %u/%u",
    [XSTR_TX_DUMMY]          = "Фиктивных выходов: %u, 0 XMR",
    [XSTR_TX_IN_OUT]         = "Входов / выходов",
    [XSTR_TX_HIGH_FEE_TITLE] = "Высокая комиссия",
    [XSTR_TX_HIGH_FEE_BODY]  = "Комиссия %s XMR: больше 0.01 XMR\n"
                               "или 10%% от суммы перевода.\n"
                               "Если сдача пропала из файла,\n"
                               "она уйдет майнерам.\n"
                               "Все равно подписать?",
    // end v5:change RU

    // v5:auth RU
    [XSTR_PW_FAILED_SINCE]   = "Неудачных попыток с последнего входа: %d",
    [XSTR_PW_CHECKING]       = "Проверка пароля",
    [XSTR_PW_EMPTY]          = "Пароль не введён",
    // end v5:auth RU

    // v5:touch RU
    [XSTR_TOUCH_TEST]        = "Проверка сенсора",
    [XSTR_TOUCH_TEST_HINT]   = "Коснитесь крестиков: точка должна быть под пальцем",
    [XSTR_TOUCH_TEST_WAIT]   = "Коснитесь экрана",
    [XSTR_CALIB_FAILED]      = "Калибровка не удалась: касания далеко от меток. Повторите.",
    // end v5:touch RU

    // v5:ui RU
    // end v5:ui RU

    // v5:game RU
    // end v5:game RU

    // v5:crash RU
    [XSTR_LAST_CRASH]        = "Прошлый запуск завершился сбоем\n"
                               "(операция %u, этап %u). Подробности\n"
                               "в журнале на ПК.",
    // end v5:crash RU

    // v6 RU
    [XSTR_PW_CORRUPT] = "Запись пароля аккаунта повреждена\nили утеряна, а кошельки на месте.\nНовый пароль их не откроет.\nНастройки > Сброс к заводским, затем\nвосстановите кошельки из seed.",
    [XSTR_DICE_MIXED] = "Броски кубика объединены с аппаратным\nГСЧ: seed не слабее лучшего из двух\nисточников. По одним броскам его\nповторить нельзя - запишите слова.",
    [XSTR_BIRTH_MONTH] = "Год и месяц сейчас (2026-10)",
    [XSTR_BIRTH_MONTH_BAD] = "Введите год и месяц, например 2026-10.\nПусто - пропустить (сканирование с 2021).",
    [XSTR_KI_CACHE_FULL] = "Не хватило памяти для кэша\nkey images (%u выходов): %u не\nзаписаны. Транзакции с этими\nвыходами устройство отклонит.",
    [XSTR_KI_ROLLBACK] = "Кэш key images этого кошелька заменён\nстарой копией и не загружен. Отметки\nо потраченных выходах могли пропасть.\nВыгрузите outputs из Feather заново.",
    [XSTR_PW_STAGE_CHECK] = "Проверка пароля",
    [XSTR_PW_STAGE_UPGRADE] = "Усиление защиты пароля (один раз)",
    [XSTR_PW_STAGE_NEW] = "Вычисление ключа нового пароля",
    [XSTR_PW_STAGE_REKEY] = "Перешифровка кошельков",
    [XSTR_SEED_CAKE] = "Фраза зашифрована passphrase\n(формат Cake Wallet / Cupcake).\nНа следующем шаге введите\nэту passphrase.",
    [XSTR_PP_REQUIRED] = "Для этой фразы passphrase\nобязательна.",
    [XSTR_PP_OPEN_CAKE] = "Кошелёк Cake / Cupcake.\nВведите passphrase:\nбез неё он не откроется.",
    [XSTR_WL_SD] = "Файлы на SD-карте",
    [XSTR_SD_TITLE] = "SD-карта",
    [XSTR_SD_NO_CARD] = "Карта не найдена.\nВставьте microSD (FAT32)\nи повторите.",
    [XSTR_SD_EMPTY] = "В корне карты нет файлов\nFeather: outputs или\nнеподписанных транзакций.",
    [XSTR_SD_SAVED] = "Записано на карту:\n%s",
    [XSTR_SD_OUTPUTS] = "Outputs -> key images",
    [XSTR_SD_UNSIGNED] = "Неподписанная транзакция",
    [XSTR_SD_DONE] = "обработан",
    [XSTR_SD_INSERT] = "Вставьте microSD (FAT32).\nСписок файлов появится сам.",
    [XSTR_WL_SD_VK] = "View key на SD-карту",
    [XSTR_SD_VK_WARN] = "В файл на карте попадут адрес\nи private view key: любой, кто\nпрочтёт карту, увидит все\nвходящие платежи. Записать?",
    [XSTR_SD_VK_NONE] = "У этого кошелька нет\nprivate view key.",
    [XSTR_PW_WEAK] = "Слабый пароль: только цифры\nили одинаковые символы.\nУстройство в чужих руках\nподберёт его. Оставить?",
    // end v6 RU
    // v9 RU
    [XSTR_USER_ADD]      = "Добавить аккаунт",
    [XSTR_USER_DELETE]   = "Удалить этот аккаунт",
    [XSTR_USER_ADD_HINT] = "У нового аккаунта свой\nпароль и свои кошельки.\nНа устройстве не видно,\nсколько аккаунтов есть.",
    [XSTR_USER_ADDED]    = "Аккаунт добавлен.\nЗаблокируйте устройство и\nвведите его пароль.",
    [XSTR_USER_FULL]     = "Нет места для ещё одного\nаккаунта.",
    [XSTR_USER_DEL_WARN] = "Удалить этот аккаунт и все\nего кошельки? Другие\nаккаунты останутся. Если\nдругих нет, поможет только\nсброс к заводским.",
    [XSTR_USER_DELETED]  = "Аккаунт удалён.",
    [XSTR_PW_TAKEN]      = "Этот пароль нельзя\nиспользовать. Выберите\nдругой.",
    [XSTR_USER_NA]       = "Сейчас недоступно:\nзаблокируйте и снова\nразблокируйте устройство.",
    [XSTR_ACCOUNT_NAME]  = "Имя аккаунта",
    [XSTR_ACCOUNT_RULES] = "Имя: от 1 до 15 символов",
    [XSTR_PP_HINT]       = "Подсказка passphrase",
    [XSTR_PP_HINT_ASK]   = "Подсказка (можно пусто)",
    [XSTR_PP_HINT_WARN]  = "Подсказку покажут перед\nвводом passphrase. Её увидит\nкаждый, кто вошёл в этот\nаккаунт: не пишите в неё\nсам passphrase.\n\nПодсказка демаскирует: по\nней видно, что у кошелька\nесть passphrase-кошелёк.\nБез подсказки этого не\nвидно.",
    [XSTR_PP_HINT_SHOW]  = "Подсказка: %s",
    [XSTR_PP_HINT_RULES] = "Подсказка: до 31 символа",
    [XSTR_KI_STORAGE_FULL] = "Память устройства заполнена:\nкэш key images не сохранён.\nРезультат верный, но при\nследующей синхронизации\nвыходы придётся выгрузить\nзаново.",
    [XSTR_KI_SAVE_FAIL]  = "Кэш key images не сохранён.\nРезультат верный; при\nследующей синхронизации\nвыгрузите все выходы.",
    [XSTR_RESET_PHRASE_Q] = "Введена фраза сброса.\nСтереть все аккаунты\nи все кошельки?",
    [XSTR_PW_LEFT]       = "До стирания устройства\nосталось попыток: %d.",
    [XSTR_CHILD_PIN]     = "Слишком много\nневерных паролей.",
    [XSTR_DEVID_TITLE]   = "ID устройства",
    [XSTR_DEVID_BODY]    = "ID: %s\n\nВведите любую фразу, и устройство покажет ответ, который может дать только этот чип. Запишите ответы на несколько своих фраз и позже сверяйте их: так видно, что устройство не подменили.\nФразы и ответы не связаны с паролями и кошельками.",
    [XSTR_DEVID_CHECK]   = "Ввести фразу",
    [XSTR_DEVID_PHRASE]  = "Фраза",
    [XSTR_DEVID_ANSWER]  = "ID: %s\n\nОтвет устройства:\n%s",
    [XSTR_SETG_SCREEN]   = "Экран",
    [XSTR_SETG_INPUT]    = "Клавиатура и язык",
    [XSTR_SETG_SECURITY] = "Безопасность",
    [XSTR_SETG_ACCOUNT]  = "Учётная запись",
    [XSTR_SETG_FIRMWARE] = "Прошивка",
    [XSTR_SETG_SYSTEM]   = "Система",
    [XSTR_WIPE_PW]       = "Пароль стирания",
    [XSTR_WIPE_HINT]     = "Если ввести его вместо пароля при входе, устройство сразу сотрёт все учётные записи, кошельки и настройки. Снаружи это выглядит как поломка: проверка пароля, ошибка памяти, перезапуск и долгий поток ошибок.\nПароль один на устройство, новый заменяет старый. Совпасть с паролем учётной записи он не может.\nБез записанных seed-фраз кошельки не вернуть.",
    [XSTR_WIPE_SET]      = "Задать или заменить",
    [XSTR_WIPE_CLEAR]    = "Убрать",
    [XSTR_WIPE_NEW]      = "Пароль стирания",
    [XSTR_WIPE_DONE]     = "Пароль стирания задан.",
    [XSTR_WIPE_CLEARED]  = "Пароль стирания убран.",
    [XSTR_WIPE_TAKEN]    = "Это пароль учётной записи.\nВыберите другой.",
    [XSTR_PW_WARN_LEFT]  = "Осталось попыток: %d.\nПосле них все данные на устройстве будут стёрты.",
    [XSTR_PW_WARN_GO]    = "Понимаю",
    [XSTR_FAULT_TITLE]   = "Ошибка памяти",
    [XSTR_FAULT_RESTART] = "Сбой флеш-памяти (код 0x%03X).\nУстройство будет перезапущено.",
    [XSTR_FAULT_FINAL]   = "Хранилище повреждено, данные восстановить не удалось (код 0x%04X).",
    [XSTR_FAULT_L1]      = "Ошибка CRC: сектор 0x%06X",
    [XSTR_FAULT_L2]      = "Чтение 0x%06X: таймаут, повтор %d",
    [XSTR_FAULT_L3]      = "Каталог повреждён (блок 0x%06X)",
    [XSTR_FAULT_L4]      = "Восстановление 0x%06X: ошибка %d",
    [XSTR_FAULT_L5]      = "Таблица разделов: 0x%06X не совпадает",
    [XSTR_WIPE_LIMIT]    = "Попыток до стирания",
    [XSTR_WIPE_LIMIT_Q]  = "После стольких неверных паролей подряд устройство сотрёт всё (выглядит как ошибка памяти). Сейчас: %d.",
    [XSTR_WIPING]        = "Стирание устройства...",
    [XSTR_WAIT_H]        = "%u ч %02u мин",
    [XSTR_WAIT_M]        = "%u мин %02u с",
    [XSTR_WAIT_S]        = "%u с",
    [XSTR_FS_CONVERT]    = "Обновление хранилища",
    [XSTR_FS_CONVERT_NOTE] = "Один раз. Не выключайте.",
    [XSTR_FS_CONVERT_FAIL] = "Хранилище не обновлено:\n%s (файлов %u, %u КБ).\nУстройство работает\nсо старым форматом.",
    [XSTR_FS_CONVERT_Q]  = "Хранилище прошлой прошивки\nнужно один раз перевести\n(файлов %u, %u КБ).\nНЕ выключайте питание около\nминуты: обрыв сейчас сотрёт\nкошельки. Seed-фразы на бумаге?",
    [XSTR_FS_LATER]      = "Остаётся старый формат.\nПеревод предложат при\nследующем включении.",
    [XSTR_PW_STAGE_OPEN] = "Открытие аккаунта",
    [XSTR_BUSY]          = "Подождите...",
    [XSTR_KI_LOADING]    = "Загрузка кэша key images",
    [XSTR_SAVING]        = "Сохранение",
    [XSTR_FS_LOST]       = "Перевод хранилища прерван:\nкошельки потеряны.\nВосстановите их из seed\nили сделайте сброс к заводским.",
    [XSTR_WL_NETWORK]    = "Сеть: %s",
    [XSTR_WL_NET_SET]    = "Сеть кошелька изменена.\nАдреса и подписи теперь\nдля сети %s.",
    [XSTR_CHECK_SEED]    = "Проверить seed",
    [XSTR_CHECK_SEED_HINT] = "Введите seed-фразу этого\nкошелька. Устройство скажет\nтолько, совпадает ли она.",
    [XSTR_CHECK_SEED_OK] = "Фраза совпадает\nс этим кошельком.",
    [XSTR_CHECK_SEED_BAD] = "Фраза НЕ совпадает\nс этим кошельком.",
    [XSTR_CHECK_SEED_INVALID] = "Это не верная фраза:\nне сходится контрольная сумма.",
    [XSTR_KI_GROWN]      = "Кэш key images аккаунта\nвырос до %u КБ.\nПо размеру в дампе памяти\nвидно, что аккаунт настоящий.\nБезопасность снижена: создайте\nновый кошелёк и переведите\nсредства на него.",
    [XSTR_WL_BALANCE]    = "Баланс",
    [XSTR_BAL_EST]       = "~ %s XMR\nна момент последней\nсинхронизации (выходов: %u).",
    [XSTR_BAL_UNKNOWN]   = "Сумма %u выходов неизвестна:\nвыгрузите все выходы заново.",
    [XSTR_BAL_MANUAL]    = "%s XMR\n(введено вручную; заменится\nпри следующей синхронизации)",
    [XSTR_BAL_NONE]      = "Выходов пока нет. Обработайте\nвыгрузку выходов из Feather.",
    [XSTR_BAL_TXS]       = "Транзакции",
    [XSTR_BAL_TX_NONE]   = "Подписанных транзакций нет.",
    [XSTR_BAL_TX_LINE]   = "#%u  %s XMR -> %s...\nкомиссия %s",
    [XSTR_BAL_TX_OWN]    = "#%u  себе, комиссия %s",
    [XSTR_BAL_SET]       = "Задать вручную",
    [XSTR_BAL_ENTER]     = "Баланс, XMR (например 1.25)",
    [XSTR_BAL_BAD]       = "Это не сумма.",
    [XSTR_BAL_CLEAR]     = "Вернуть расчётный",
    [XSTR_SET_BALANCE]   = "Учёт баланса",
    [XSTR_BAL_OFF_Q]     = "Выключить учёт баланса?\nСуммы выходов и списки\nтранзакций этого аккаунта\nбудут стёрты.",
    [XSTR_JTAG_LOCK]     = "Запретить перепрошивку",
    [XSTR_JTAG_W1]       = "Будут прожжены eFuse: JTAG\nи режим загрузки по USB/UART\nотключатся навсегда.\nОбновить или заменить прошивку\nбудет НЕЛЬЗЯ. Отменить нельзя.",
    [XSTR_JTAG_W2]       = "От программатора, подключённого\nпрямо к микросхеме флеш-памяти,\nэто не защищает: это делает\nтолько secure boot.",
    [XSTR_JTAG_W3]       = "Последнее предупреждение.\nДальше: число с экрана,\nзатем пароль аккаунта.",
    [XSTR_JTAG_DONE]     = "Готово. Перепрошивка\nи отладка запрещены.",
    [XSTR_JTAG_LOCKED]   = "Перепрошивка уже запрещена.",
    [XSTR_JTAG_FAIL]     = "eFuse не прожжены: %s",
    [XSTR_JTAG_W_NOAB] = "Прошивка собрана без второго\nслота (вариант %s). После\nблокировки обновить её\nбезопасно будет НЕЛЬЗЯ:\nни кабелем, ни с SD-карты.\nДО блокировки прошейте\nвариант %s (flash full).",
    [XSTR_JTAG_W_PT]     = "Таблица разделов устарела:\nнет второго слота прошивки.\nЛучше перешить плату\nс компьютера (flash full)\nДО блокировки: после неё\nтаблицу безопасно\nуже не обновить.",
    [XSTR_JTAG_W_SMALLFW] = "Прошивка собрана для %u МБ,\nа на плате %u МБ.\nПосле блокировки заменить её\nна сборку для %u МБ\nбудет НЕЛЬЗЯ.",
    [XSTR_FW_CHECK] = "Проверка прошивки",
    [XSTR_FW_CHECKING] = "Проверка образов...",
    [XSTR_FW_CHECK_BODY] = "Работает слот %s:\n%s\n\n%s\n\nфлеш %u МБ, сборка %s,\nтаблица %s\nELF SHA-256:\n%.16s\n%.16s\n%.16s\n%.16s\nСравните с elf_sha256.txt\nиз папки прошивки.",
    [XSTR_FW_OK] = "в порядке",
    [XSTR_FW_BAD] = "ПОВРЕЖДЁН",
    [XSTR_FW_EMPTY] = "пусто",
    [XSTR_FW_OTHER] = "Второй слот %s:\n%s",
    [XSTR_FW_NOSLOT] = "Второго слота нет",
    [XSTR_FLASH_LINE] = "флеш %u МБ, сборка %s,\nтаблица %s, слотов %u",
    [XSTR_PT_UPDATE] = "Обновить таблицу разделов",
    [XSTR_PT_W1] = "Таблица разделов будет\nзаменена: %s -> %s.\nПоявится второй слот\nпрошивки (app1) для\nобновлений с SD-карты.\nКошельки не трогаются:\nадрес хранилища прежний,\nоно может только вырасти.",
    [XSTR_PT_W_UNLOCKED] = "Перезапись длится доли\nсекунды. Если в этот момент\nпропадёт питание, устройство\nне запустится, пока его не\nперешить кабелем (flash full).\nКошельки при этом сохранятся.",
    [XSTR_PT_W_LOCKED] = "Перепрошивка кабелем\nзапрещена (eFuse). Если во\nвремя перезаписи пропадёт\nпитание, устройство НЕЛЬЗЯ\nбудет восстановить НИКОГДА.\nПродолжайте, только если\nseed всех кошельков на\nбумаге и питание надёжно.",
    [XSTR_PT_W_POWER] = "Подключите надёжное питание\n(USB от компьютера или\nзаряженный аккумулятор)\nи не трогайте устройство\nдо перезагрузки.",
    [XSTR_PT_LOW_BATT] = "Заряд %d%%: мало для этой\nоперации. Подключите USB.",
    [XSTR_PT_LOCKED_OFF] = "На устройстве с запретом\nперепрошивки эта операция\nв этой сборке выключена\n(MW_PT_UPDATE_ON_LOCKED),\nпока её не проверят на\nнезаблокированной плате.\nНичего не изменилось.",
    [XSTR_PT_WRITING] = "Запись таблицы.\nНЕ ВЫКЛЮЧАЙТЕ!",
    [XSTR_PT_DONE] = "Таблица записана и\nпроверена. Устройство\nперезагрузится.",
    [XSTR_PT_TEST_FAIL] = "Пробная запись не удалась:\nтаблица не тронута.\nОбновите её кабелем\n(flash full).",
    [XSTR_PT_RESTORED] = "Новая таблица прочиталась\nневерно; старая записана\nобратно и проверена.\nНичего не изменилось.",
    [XSTR_PT_BROKEN] = "Таблица повреждена!\nНЕ ВЫКЛЮЧАЙТЕ устройство:\nпока оно работает, перешейте\nего кабелем (flash full).\nЕсли перепрошивка кабелем\nзапрещена, после выключения\nего не восстановить.",
    [XSTR_FLASH_SMALLER_TITLE] = "Прошивка не для этой платы",
    [XSTR_FLASH_HDR]     = "Прошивка собрана для %u МБ\nфлеша, а в Arduino IDE\nвыбран Flash Size %u МБ.\nУстройство остановлено:\nнастройки и кошельки\nне тронуты. Выберите\nTools > Flash Size = %u MB\n(или соберите build.bat)\nи прошейте снова.",
    [XSTR_FLASH_SMALLER] = "Прошивка собрана для %u МБ,\nа на плате %u МБ.\nУстройство остановлено:\nнастройки и кошельки\nне тронуты. Прошейте\nвариант для этой платы:\nbuild.bat release %s.\nКошельки прежней прошивки\nона найдёт и перенесёт.",
    [XSTR_FS_ADOPT_TITLE] = "Хранилище",
    [XSTR_FS_ADOPTED] = "Кошельки, сохранённые\nпрошивкой для меньшего\nфлеша, перенесены в\nхранилище этой разметки\nи проверены.",
    [XSTR_FS_FOREIGN] = "Хранилище не открывается.\nНайдены кошельки разметки\n%s, но перенести их сюда\nнельзя (области пересекаются\nили слотов больше).\nНичего не стёрто. Прошейте\nобратно вариант %s.",
    [XSTR_SET_GAME]      = "Сапёр при включении",
    [XSTR_GAME_HOWTO]    = "Устройство будет включаться\nкак игра \"Сапёр\".\n\nКак открыть экран пароля:\n1. Наступите на мину.\n2. Нажмите на взорванную мину\n   3 раза за 2 секунды\n   (кнопками: выберите её и\n   3 раза нажмите SELECT).\n\nЗапомните это: без жеста\nэкрана пароля не будет.",
    [XSTR_GAME_TURN_ON]  = "Включить",
    [XSTR_WL_OPEN_PP]    = "Открыть с passphrase",
    [XSTR_TXL_RECEIVED]  = "Получено (новые сверху)",
    [XSTR_TXL_SENT]      = "* Подписано на устройстве",
    [XSTR_TXL_ELSEWHERE] = "? Потрачено не здесь",
    [XSTR_TXL_UNKNOWN]   = "? Сумма неизвестна: %u вых.",
    [XSTR_TXL_OUTS]      = "%u вых.",
    [XSTR_TXL_SPENT]     = "потрачено",
    [XSTR_TXL_CHANGE]    = "сдача *",
    [XSTR_TXL_NOTX]      = "? транзакция неизвестна",
    [XSTR_TXL_LEGEND]    = "* - подписано этим устройством\n? - устройство знает не всё",
    [XSTR_TXL_HINT_FULL] = "Суммы части выходов неизвестны.\n"
                           "Выгрузите в кошельке на ПК ВСЕ\n"
                           "outputs (monero-wallet-cli:\n"
                           "export_outputs all FILE) и\n"
                           "передайте устройству.",
    [XSTR_KI_ALL_SAVED]   = "Все сохранённые key images",
    [XSTR_KI_SAVED_FULL]  = "Файл outputs полный: все\n"
                            "key images уже в ответе.",
    [XSTR_KI_SAVED_NONE]  = "Сохранённых key images перед\n"
                            "выходом #%u нет: отправлены\n"
                            "только новые. Для всех нужен\n"
                            "полный экспорт outputs.",
    [XSTR_KI_SAVED_ADDED] = "Добавлено %u сохранённых\n"
                            "key images (выходы #%u-#%u).\n"
                            "Выходы до #%u в файл не вошли.",
    [XSTR_WL_QR]            = "QR: синхронизация / подпись",
    [XSTR_QR_SCAN_TITLE]    = "QR из Feather",
    [XSTR_SCAN_PROGRESS]    = "Принято: %d%%",
    [XSTR_QR_KI_TITLE]      = "Key images -> Feather",
    [XSTR_QR_SIGNED_TITLE]  = "Подписано -> Feather",
    [XSTR_QR_KI_DONE]       = "Key images (%u) показаны\nкак QR.",
    [XSTR_QR_TX_DONE]       = "Подписанная транзакция\nпоказана как QR.",
    [XSTR_QR_NOT_INPUT]     = "Это не экспорт outputs и не\nнеподписанная транзакция\n(QR: %s).",
    [XSTR_BAL_PENDING]      = "Ждут подтверждения:\n%s XMR (выходов: %u)",
    [XSTR_BAL_PEND_MENU]    = "Неподтверждённые",
    [XSTR_PEND_ITEM]        = "#%u  %s XMR -> %s...",
    [XSTR_PEND_ITEM_OWN]    = "#%u  себе",
    [XSTR_PEND_OLD]         = "Подписаны раньше (%u вых.)",
    [XSTR_PEND_ASK]         = "Транзакция #%u не была\nотправлена?\n\nЕё входы (%s XMR)\nвернутся в баланс. Если она\nвсё же в сети, следующая\nсинхронизация это покажет.",
    [XSTR_PEND_ASK_OLD]     = "Эти входы (%s XMR) подписаны\nпрежней прошивкой. Транзакции\nне были отправлены?\n\nВходы вернутся в баланс.",
    [XSTR_PEND_YES]         = "Не отправлена",
    [XSTR_PEND_NONE]        = "Неподтверждённых\nтранзакций нет.",
    [XSTR_TXS_PENDING]      = "  [ждёт подтверждения]",
    [XSTR_TXS_CONFIRMED]    = "  [в сети]",
    [XSTR_TXS_UNSENT]       = "  [не отправлена]",
    [XSTR_SYNC_SETTLED]     = "Подписанные здесь: входов\nв сети %u, не отправлено %u\n(вернулись в баланс).",
    [XSTR_SYNC_PENDING]     = "Ещё ждут подтверждения\nвходов: %u. Их подтвердит\nкомпьютер, который уже видел\nтранзакцию в сети.",
    [XSTR_PP_REVIEW]        = "Passphrase (%u симв.):\n\"%s\"",
    [XSTR_PP_REVIEW_EMPTY]  = "Passphrase пустая.",
    [XSTR_PP_OPEN]          = "Войти",
    [XSTR_BOOTONLY]         = "Прошивка только с BOOT",
    [XSTR_BOOTONLY_W1]      = "Будут прожжены eFuse: JTAG\nотключится, а программа больше\nне сможет перевести чип\nв режим загрузки.\nПрошить можно будет только\nс зажатой кнопкой BOOT.\nОтменить нельзя.",
    [XSTR_BOOTONLY_W2]      = "Если на плате USB-UART мост\nсам дёргает BOOT и RESET\n(прошивка шла без кнопки),\nэто его не остановит: для чипа\nон то же, что кнопка.\nНе прошитое вашим ключом\nостанавливает только secure boot.",
    [XSTR_BOOTONLY_DONE]    = "Готово. Прошивка - только\nс зажатой кнопкой BOOT.",
    [XSTR_BOOTONLY_ALREADY] = "Уже включено.",
    [XSTR_RNG_FAULT_TITLE]  = "Неисправен ГСЧ",
    [XSTR_RNG_FAULT]        = "Аппаратный генератор случайных\nчисел не прошёл самопроверку.\nНовые кошельки создавать\nнельзя. Подпись работает\nбезопасно (nonce привязаны\nк ключам), но рекомендуем\nперевести средства на кошелёк\nс исправного устройства.",
    [XSTR_RNG_FAULT_CREATE] = "ГСЧ неисправен: создание\nнового seed заблокировано.\nСоздайте кошелёк на исправном\nустройстве и переведите\nсредства туда.",
    [XSTR_RNG_FAULT_EFUSE]  = "ГСЧ неисправен: ключ eFuse\nнельзя прожечь (это навсегда,\nа ключ был бы предсказуем).\nУстройство не может быть\nнастроено.",
    [XSTR_SEED_WEAK_TITLE]  = "Слабый seed",
    [XSTR_SEED_WEAK_HEAD]   = "Эта фраза не похожа на\nслучайную:",
    [XSTR_SEED_WEAK_WORDS]  = "- повторы или ряды слов",
    [XSTR_SEED_WEAK_BITS]   = "- в ключе есть закономерность",
    [XSTR_SEED_WEAK_SMALL]  = "- ключ слишком мал (подбирается)",
    [XSTR_SEED_WEAK_TAIL]   = "Её могут знать или подобрать\nдругие. Импортируйте только\nчтобы сразу вывести средства\nна новый кошелёк. Продолжить?",
    // 2026-11: key image storage nearly full / RAM fallback
    [XSTR_KI_LOW_TITLE]     = "Память почти заполнена",
    [XSTR_KI_LOW]           = "Хранилище key images почти\nзаполнено: поместится ещё\nоколо %u.\nКогда место кончится, новые\nkey images будут только в RAM\nдо закрытия кошелька.\nЛучше перевести средства на\nновый кошелёк и удалить\nненужные.",
    [XSTR_KI_RAM_TITLE]     = "Аварийный режим",
    [XSTR_KI_RAM_MODE]      = "Key images не сохранены:\n%s.\nАварийный режим: key images\nэтой сессии хранятся\nтолько в RAM.\n\nПодписать перевод можно\nсейчас. При закрытии\nкошелька, блокировке или\nвыключении они стираются:\nв следующий раз сначала\nсделайте полный export\noutputs. Не подписывайте\nодин перевод дважды.\nСохранение повторится\nпри следующей синхронизации.",
    [XSTR_KI_FULL_OPEN]     = "Хранилище key images\nзаполнено. Новые key images\nэтой сессии будут только\nв RAM: синхронизируйте\nвыходы (полный export\noutputs) перед каждой\nподписью. Переведите\nсредства на новый кошелёк.",
    [XSTR_KI_RAM_CLOSE]     = "Key images этой сессии не\nсохранены (аварийный\nрежим) и стёрты.\nВ следующий раз сначала\nсделайте полный export\noutputs.",
    [XSTR_KI_RAM_CLOSE_ASK] = "Key images этой сессии есть\nтолько в RAM и сотрутся\nпри закрытии. Закрыть\nкошелёк?",
    [XSTR_WL_RAM_MODE]      = "Key images: только RAM",
    [XSTR_WL_PP_CLOSE]      = "Close Wallet (без passphrase)",
    [XSTR_KI_WHY_FULL]      = "хранилище заполнено",
    [XSTR_KI_WHY_RAM]       = "не хватает RAM",
    [XSTR_KI_WHY_IO]        = "ошибка флеш-памяти",
    [XSTR_KI_RAM_OPEN]      = "Сохранённые key images не\nзагружены (ошибка чтения\nили нехватка RAM). Файл\nне изменится: в нём всё\nцело.\n\nАварийный режим: новые key\nimages только в RAM.\nЗакройте и откройте\nкошелёк снова, если не\nпомогло - перезагрузите\nустройство. Перед подписью\nсделайте полный export\noutputs.",
    [XSTR_KI_LOW_RAM]       = "Мало RAM для key images:\nпоместится ещё около %u.\nКогда RAM кончится, новые\nkey images не добавятся.\nЛучше перевести средства на\nновый кошелёк.",
    [XSTR_KI_FULL_OPEN_RAM] = "Не хватает RAM для новых\nkey images: синхронизируйте\nвыходы (полный export\noutputs) перед каждой\nподписью. Переведите\nсредства на новый кошелёк.",
    // 2026-11-28: PIN in place of the passphrase, the free space page
    [XSTR_PP_PAD_HINT]      = "Passphrase, цифры",
    [XSTR_WL_PIN]           = "PIN вместо passphrase",
    [XSTR_PIN_ENTER]        = "Введите PIN",
    [XSTR_PIN_NEW]          = "Новый PIN (4-16 цифр).\nСтарый PIN не нужен.",
    [XSTR_PIN_REPEAT]       = "Тот же новый PIN ещё раз",
    [XSTR_PIN_MISMATCH]     = "PIN не совпадают:\nвведено %u и %u цифр.\nОба раза нужен новый\nPIN, старый не нужен.",
    [XSTR_PIN_RULES]        = "PIN: от 4 до 16 цифр.",
    [XSTR_PIN_INFO]         = "PIN открывает этот\npassphrase-кошелёк вместо\npassphrase: введите его в\n\"Open passphrase\" на\nцифровой клавиатуре, и\nпосле блокировки тоже.\n3 неверных PIN подряд\nстирают PIN: тогда\nвведите passphrase и\nзадайте новый PIN.",
    [XSTR_PIN_SET_NEW]      = "Задать новый PIN",
    [XSTR_PIN_FORGET]       = "Удалить PIN",
    [XSTR_PIN_SET_DONE]     = "PIN сохранён.\nВ \"Open passphrase\"\nтеперь можно вводить PIN.\nPassphrase по-прежнему\nработает.",
    [XSTR_PIN_FORGET_ASK]   = "Удалить PIN? Кошелёк\nбудет открываться только\nпо passphrase.",
    [XSTR_PIN_FORGOTTEN]    = "PIN удалён.",
    [XSTR_PIN_WRONG]        = "Неверная passphrase\nили PIN.\nОсталось попыток PIN: %u",
    [XSTR_PIN_ERASED]       = "Неверный PIN 3 раза\nподряд: PIN стёрт.\nВведите passphrase и\nзадайте новый PIN.",
    [XSTR_PIN_WEAK]         = "Внимание: PIN ослабляет\nзащиту.\nPIN короче passphrase, и\nкошелёк открывается им\nбез passphrase. Ключ\nкошелька теперь закрыт\nне только passphrase, но\nи PIN. Кто\nзнает пароль устройства,\nможет попробовать 3 PIN.\nPassphrase на бумаге\nобязательна.\nЗадать PIN?",
    [XSTR_PIN_WEAK_OK]      = "Задать PIN",
    [XSTR_FREE_SPACE]       = "Свободное место",
    [XSTR_SPACE_SLOT]       = "Слот аккаунта\n контейнер: %u КБ\n key images: %u",
    [XSTR_SPACE_SLOT_FREE]  = "\n свободно: ~%u КБ\n ещё ~%u key images",
    [XSTR_SPACE_SLOT_FULL]  = "\n свободного места нет",
    [XSTR_SPACE_OPEN]       = "\n в этом кошельке: %u",
    [XSTR_SPACE_BY_RAM]     = "\n (предел сейчас: RAM)",
    [XSTR_SPACE_UNREAD]     = "\n (контейнер не прочитан)",
    [XSTR_SPACE_DISK]       = "\n\nХранилище (флеш)\n всего: %u КБ\n занято: %u КБ\n свободно: %u КБ\n резерв для других\n аккаунтов: %u КБ",
    // 2026-11-28: firmware update from the SD card
    [XSTR_FWU_TITLE] = "Обновить прошивку с SD",
    [XSTR_FWU_NO_SLOT] = "ОПАСНО: один слот\nпрошивки (вариант %s).\nНовая прошивка запишется\nповерх работающей. Сбой\nпитания в это время\n(около минуты) - и\nустройство не запустится,\nтолько прошивка кабелем.\nОтката нет. Безопасно:\nвариант %s (два слота).",
    [XSTR_FWU_NO_KEY] = "В прошивке нет ключа\nобновлений (собрана без\nkeys/). Соберите её\nbuild-update или\nbuild-secure и прошейте\nкабелем один раз.",
    [XSTR_FWU_NO_FILES] = "На карте нет файлов\nпрошивки: *.bin в корне\nили в папке /update.",
    [XSTR_FWU_CHECKING] = "Проверка подписи файла.\nФлеш пока не трогается.",
    [XSTR_FWU_WHY_NOT_IMAGE] = "Это не прошивка ESP32-S3\n(или файл обрезан).",
    [XSTR_FWU_WHY_TOO_BIG] = "Файл больше слота\nпрошивки этой разметки.",
    [XSTR_FWU_WHY_NO_SIG] = "Файл не подписан.\nНужен файл из\nbuild-update (папка sd/).",
    [XSTR_FWU_WHY_BAD_SIG] = "Подпись не сходится:\nфайл повреждён или\nизменён. Отказано.",
    [XSTR_FWU_WHY_UNKNOWN_KEY] = "Файл подписан другим\nключом, не ключом этого\nустройства. Отказано.",
    [XSTR_FWU_WHY_NO_INFO] = "В файле нет данных о\nверсии и плате\n(прошивка до 0.3.7?).",
    [XSTR_FWU_WHY_BOARD] = "Прошивка для другой\nплаты: %s.\nЭто устройство: %s.",
    [XSTR_FWU_WHY_LAYOUT] = "Прошивка для разметки\nфлеша %s, а у этого\nустройства %s.",
    [XSTR_FWU_WHY_OLDER] = "Версия %s старше\nустановленной %s.\nОткат с SD запрещён.",
    [XSTR_FWU_WHY_SAME] = "Версия %s уже\nустановлена.\nПереустановить её?",
    [XSTR_FWU_WHY_EPOCH] = "Прошивка выпущена до\nисправления безопасности\n(эпоха %u, нужна %u).\nОтказано.",
    [XSTR_FWU_WHY_USERS] = "Прошивка для %u слотов\nаккаунтов, у этого\nустройства %u.",
    [XSTR_FWU_FEWER_SLOTS] = "\nСлотов: %u -> %u. Удалятся\nтолько гарантированно\nпустые, остальные\nостанутся.",
    [XSTR_FWU_REINSTALL] = "Переустановить",
    [XSTR_FWU_CONFIRM] = "Версия: %s -> %s\nПлата: %s\nКлюч: %s\nSHA-256 файла:\n%s\nСверьте с SHA256SUMS.",
    [XSTR_FWU_INSTALL] = "Установить",
    [XSTR_FWU_WRITING] = "Запись во второй слот.\nСтарая прошивка не\nтронута: при сбое\nона и останется.",
    [XSTR_FWU_FAIL_IO] = "Ошибка чтения карты или\nзаписи флеша. Старая\nпрошивка не тронута.",
    [XSTR_FWU_FAIL_CHECK] = "Записанное не совпало с\nпроверенным файлом\n(карту меняли?). Слот\nочищен, старая прошивка\nне тронута.",
    [XSTR_FWU_DONE] = "Прошивка записана и\nпроверена. Перезапуск.\nПосле него войдите с\nпаролем: только тогда\nновая прошивка\nостанется. Перезапуск без\nвхода вернёт старую.",
    [XSTR_FWU_UPDATED] = "Прошивка обновлена:\n%s -> %s.",
    [XSTR_FWU_ROLLED_BACK] = "Новая прошивка %s не\nподтверждена (не\nзапустилась или не было\nвхода с паролем).\nСнова работает %s.",
    [XSTR_JTAG_W_NOKEY] = "В прошивке нет ключа\nобновлений с SD. После\nблокировки её не обновить\nничем. Сначала прошейте\nсборку с ключом\n(build-update) кабелем.",
    [XSTR_FWU_INPLACE_GO] = "На свой риск",
    [XSTR_FWU_INPLACE_LAST] = "Последнее подтверждение.\nСейчас прошивка будет\nзаписана поверх\nработающей. Не\nвыключайте питание, пока\nустройство само не\nперезапустится (около\nминуты).",
    [XSTR_FWU_INPLACE_READ] = "Чтение файла в память и\nпроверка. Флеш пока не\nтронут.",
    [XSTR_FWU_INPLACE_WRITING] = "ИДЕТ ЗАПИСЬ.\nНЕ ВЫКЛЮЧАЙТЕ ПИТАНИЕ.\nЭкран не меняется до\nперезапуска (около\nминуты).",
    [XSTR_FWU_INPLACE_NOMEM] = "Не хватило памяти\n(PSRAM) для копии\nпрошивки. Ничего не\nзаписано.",
    [XSTR_FWU_INPLACE_BATT] = "Заряд %d%%: для записи\nповерх прошивки нужно\nне меньше 50%% или USB.",
    [XSTR_ROTATION] = "Поворот экрана",
    [XSTR_ROT_DEG] = "%d град.",
    [XSTR_ROT_KEEP_Q] = "Оставить так?\nБез ответа вернётся\nпрежний через %d с.",
    [XSTR_ROT_KEEP] = "Оставить",
    [XSTR_ROT_UNDO] = "Вернуть",
    [XSTR_FW_TRIAL] = "пробная",
    [XSTR_FW_NEXT] = "Следующий запуск: %s",
    [XSTR_FW_GO_NO_INFO] = "Запустить нельзя: не\nColdPunk или 0.3.6\nи старее.",
    [XSTR_FW_GO_BOARD] = "Запустить нельзя:\nпрошивка другой платы.",
    [XSTR_FW_GO_LAYOUT] = "Запустить нельзя:\nдругая разметка флеша.",
    [XSTR_FW_GO_EPOCH] = "Запустить нельзя: ниже\nэпоха безопасности.",
    [XSTR_FW_GO_TRIAL] = "Эта прошивка ещё\nпробная: перезапуск и\nтак вернёт прежнюю.",
    [XSTR_FW_ONCE_BTN] = "1 раз: %s",
    [XSTR_FW_FOREVER_BTN] = "Перейти на %s",
    [XSTR_FW_ONCE_Q] = "Запустить один раз\nпрошивку %s\n(слот %s) в режиме\nвосстановления?\n\nПосле пароля будет\nтолько меню\nвосстановления: файлы\nкошельков не читаются\nи не меняются.\n\nЛюбой перезапуск\nвернёт %s.",
    [XSTR_FW_FMT_OLDER] = "\n\nВнимание: та прошивка\nзнает более старый\nформат данных и может\nне открыть аккаунты.",
    [XSTR_FW_ONCE_GO] = "Запустить",
    [XSTR_FW_FOREVER_Q] = "Прошивка %s\n(слот %s) не умеет\nзапуск один раз.\n\nПереход будет\nПОСТОЯННЫМ: вернуться\nна %s можно\nтолько обновлением\nс SD или кабелем.\n\nСтарая прошивка будет\nчитать и менять файлы,\nзаписанные новой. Если\nформат изменился,\nаккаунты могут не\nоткрыться.\n\nСиды должны быть\nзаписаны на бумаге.",
    [XSTR_FW_FOREVER_CODE] = "Перейти на старую\nпрошивку навсегда?",
    [XSTR_RCV_TITLE] = "Режим восстановления",
    [XSTR_RCV_SUB] = "Прошивка %s. Файлы\nкошельков не читаются.",
    [XSTR_RCV_BACK] = "Вернуться на %s",
    [XSTR_RCV_KEEP] = "Оставить эту прошивку",
    [XSTR_RCV_KEEP_Q] = "Оставить прошивку %s\nнасовсем?\n\nОна начнёт обычную\nработу: прочитает и\nможет изменить файлы,\nзаписанные новой\nверсией. Вернуться на\n%s можно будет\nтолько обновлением\nс SD или кабелем.",
    [XSTR_RCV_LEAVE] = "Выйти из режима",
    [XSTR_RCV_RESTARTING] = "Перезапуск...",
    [XSTR_LOGO] = "Логотип",
    [XSTR_LOGO_STICKER] = "Стикер",
    [XSTR_LOGO_HEART] = "Сердце",
    [XSTR_LOGO_COIN] = "Круглый",
    [XSTR_LOGO_PUNK] = "CryptoPunks",
    [XSTR_LOGO_OWN] = "Свой",
    [XSTR_LOGO_OWN_ITEM] = "Свой логотип...",
    [XSTR_OWNLOGO_TITLE] = "Свой логотип",
    [XSTR_OWNLOGO_GREET] = "Этот рисунок показывает только ваше устройство.",
    [XSTR_OWNLOGO_FROM_SD] = "Загрузить с SD (BMP)",
    [XSTR_OWNLOGO_SHOW] = "Показать",
    [XSTR_OWNLOGO_REMOVE] = "Удалить",
    [XSTR_OWNLOGO_REMOVE_Q] = "Удалить свой логотип? После входа снова будет обычный.",
    [XSTR_OWNLOGO_PICK] = "Файл BMP",
    [XSTR_OWNLOGO_NO_FILES] = "В корне карты нет файлов .bmp.\nПодойдёт BMP без сжатия: 1, 4, 8, 16, 24 или 32 бита, до 4096 точек по стороне.",
    [XSTR_OWNLOGO_NOT_BMP] = "Это не BMP, или файл повреждён.",
    [XSTR_OWNLOGO_KIND] = "Такой BMP не подходит: нужен без сжатия, 1, 4, 8, 16, 24 или 32 бита.",
    [XSTR_OWNLOGO_SIZE] = "Картинка пустая или больше 4096 точек по стороне.",
    [XSTR_OWNLOGO_NO_MEM] = "Не хватает оперативной памяти для картинки.",
    [XSTR_OWNLOGO_NO_ROOM] = "Не хватает места в памяти устройства.",
    [XSTR_OWNLOGO_NO_KEY] = "Нет ключа устройства (eFuse): логотип нельзя сохранить.",
    [XSTR_OWNLOGO_FAIL] = "Не удалось сохранить логотип.",
    [XSTR_OWNLOGO_KEEP_Q] = "Так он будет выглядеть после входа. Оставить?",
    [XSTR_OWNLOGO_KEEP] = "Оставить",
};

static const char* const X_EN[XSTR_COUNT] = {
    [XSTR_APP_NAME]          = "Monero Cold Wallet",
    [XSTR_VERSION]           = "Version",
    [XSTR_BOOT]              = "Starting...",
    [XSTR_LOCKED]            = "Device locked",
    [XSTR_YES]               = "Yes",
    [XSTR_NO]                = "No",
    [XSTR_OK]                = "OK",
    [XSTR_CLOSE]             = "Close",
    [XSTR_MENU]              = "Menu",
    [XSTR_PROCESSING]        = "Working...",
    [XSTR_ABORTED]           = "Operation cancelled",
    [XSTR_UNSUPPORTED]       = "Not supported on this board",

    [XSTR_WALLET_ACTIVE]     = "Active wallet",
    [XSTR_WALLET_NONE]       = "No wallet selected",
    [XSTR_WALLET_EMPTY]      = "No wallets yet",
    [XSTR_WALLET_NAME]       = "Wallet name",
    [XSTR_WALLET_DELETE_Q]   = "Delete wallet\n\"%s\"?\nThe seed is erased for good.",
    [XSTR_WALLET_DELETED]    = "Wallet deleted",
    [XSTR_WALLET_CREATED]    = "Wallet created",
    [XSTR_WALLET_FULL]       = "Limit of 10 wallets reached",
    [XSTR_WALLET_UNLOCK]     = "Unlocking wallet",
    [XSTR_WALLET_SELECTED]   = "Wallet selected",

    [XSTR_CREATE_TITLE]      = "New wallet",
    [XSTR_IMPORT_TITLE]      = "Import wallet",
    [XSTR_SEED_SOURCE_TITLE] = "Entropy source",
    [XSTR_ENTROPY_SOURCE]    = "Choose the entropy source",
    [XSTR_DICE_ROLLS]        = "Rolls: %d of %d",
    [XSTR_DICE_UNDO]         = "Undo roll",
    [XSTR_DICE_BITS]         = "~%d bits of entropy",
    [XSTR_DICE_NEED_MORE]    = "At least %d rolls are required",

    [XSTR_SEED_WRITE_DOWN]   = "Write the seed phrase down on paper.\n"
                               "Never photograph it.",
    [XSTR_SEED_WRITTEN_Q]    = "Seed phrase written down?\n"
                               "The device will now ask you\nto type a few words back.",
    [XSTR_SEED_PAGE]         = "Words %d-%d of %d",
    [XSTR_VERIFY_PROMPT]     = "Enter word %d",
    [XSTR_VERIFY_FAIL]       = "Word does not match.\nCheck your copy.",
    [XSTR_VERIFY_OK]         = "Seed phrase verified",
    [XSTR_SEED_WORD_BAD]     = "Word %d is not in the dictionary",

    [XSTR_PASSPHRASE_ENTER]  = "Enter passphrase",
    [XSTR_PASSPHRASE_HINT]   = "The passphrase is always asked for.\n"
                               "It is never stored on the device.",
    [XSTR_PASSPHRASE_EMPTY_Q]= "Are you sure you want\nan empty passphrase?",
    [XSTR_PASSPHRASE_OK]     = "Passphrase accepted",

    [XSTR_ADDRESS]           = "Address",
    [XSTR_SHOW_QR]           = "Show QR",
    [XSTR_RESTORE_HEIGHT_HINT] = "Block height (0 = from the start)",

    [XSTR_CHANNEL]           = "Transfer channel",
    [XSTR_CHANNEL_SD]        = "SD card",
    [XSTR_CHANNEL_QR]        = "QR code",
    [XSTR_WAITING_FILE]      = "Waiting for a file...",

    [XSTR_TX_CHANGE]         = "Change",
    [XSTR_TX_TOTAL]          = "Total sent",
    [XSTR_TX_FULL_ADDR]      = "Full address",
    [XSTR_TX_UNLOCK_TIME]    = "Locked until",
    [XSTR_TX_SIGNED]         = "Transaction signed",
    [XSTR_TX_BALANCE_FAIL]   = "Balance mismatch:\ninputs != outputs + fee",
    [XSTR_TX_RECIPIENT]      = "Recipient %d of %d",

    [XSTR_KI_PROCESSED]      = "Processed: %d of %d",
    [XSTR_KI_ERRORS]         = "Errors: %d",

    [XSTR_QR_PART]           = "Part %d of %d",
    [XSTR_QR_PAUSE]          = "Pause",
    [XSTR_QR_RESUME]         = "Resume",
    [XSTR_SCAN_TITLE]        = "Scan QR",
    [XSTR_SCAN_HINT]         = "Point the camera at the QR code",
    [XSTR_NO_CAMERA]         = "No camera on this board",
    [XSTR_NO_QRCODE]         = "QR widget not compiled into the firmware",

    [XSTR_KB_FULL]           = "Full",
    [XSTR_KB_SCROLL]         = "Scroll",
    [XSTR_LETTERS]           = "abc",
    [XSTR_SHIFT]             = "Shift",
    [XSTR_DIGITS]            = "123",
    [XSTR_SYMBOLS]           = "#+=",
    [XSTR_SPACE]             = "Space",

    [XSTR_SETTINGS_LANG]     = "Language",
    [XSTR_SETTINGS_NETWORK]  = "New wallets' network",
    [XSTR_SETTINGS_ABOUT]    = "About",
    [XSTR_SETTINGS_SAVED]    = "Settings saved",
    [XSTR_FORMAT_SD_Q]       = "Format the SD card?\nEvery file will be erased.",
    [XSTR_CALIB_PROMPT]      = "Tap the marker in the corner",
    [XSTR_CALIB_DONE]        = "Calibration finished",
    [XSTR_MINUTES]           = "%d min",
    [XSTR_NET_MAIN]          = "Mainnet",
    [XSTR_NET_TEST]          = "Testnet",
    [XSTR_NET_STAGE]         = "Stagenet",
    [XSTR_LANG_RU]           = "Русский",
    [XSTR_LANG_EN]           = "English",
    [XSTR_EFUSE_MISSING]     = "eFuse HMAC key is not provisioned.\n"
                               "Seeds are not sealed in hardware.",

    [XSTR_EFUSE_PROVISION]   = "Provision the eFuse key",
    [XSTR_EFUSE_WARN1]       = "A random 256-bit HMAC key will be\n"
                               "burned into eFuse BLOCK_KEY%d and\n"
                               "reading that block will then be\n"
                               "disabled FOREVER.\n"
                               "eFuse bits cannot be taken back:\n"
                               "the key can never be read, changed\n"
                               "or erased - only by replacing the chip.\n"
                               "Without this key the wallets on this\n"
                               "device can only be restored from the\n"
                               "seed phrase on paper.",
    [XSTR_EFUSE_WARN2]       = "This is irreversible and happens\n"
                               "once. Burn the key now?",
    [XSTR_EFUSE_DONE]        = "eFuse key provisioned",
    [XSTR_EFUSE_NEEDED]      = "A wallet cannot be created until the\n"
                               "eFuse key has been provisioned.\n"
                               "Do it now?",
    [XSTR_EFUSE_FIRST]       = "First start. The device keeps its\n"
                               "wallets under a secret key burned\n"
                               "into the chip itself (eFuse).\n"
                               "It does not work without that key.",
    [XSTR_EFUSE_NO_BLOCK]    = "No free eFuse key block:\n%s\n"
                               "The device cannot protect wallets\n"
                               "and will not work.",
    [XSTR_EFUSE_BLOCKS]      = "eFuse key blocks",
    [XSTR_EFUSE_BLOCKS_HINT] = "* wallet key; R = read-protected",

    [XSTR_TX_MULTI]          = "The set contains several transactions.\n"
                               "Split the transfer into separate\n"
                               "operations in your wallet.",
    [XSTR_KI_FAIL_ITEM]      = "record #%d: %s",
    [XSTR_INPUT_LIMIT]       = "Maximum length reached",
    [XSTR_SEED_FIX_WORD]     = "Check word %d",

    [XSTR_IMPORT_KEYS]       = "Enter spend/view key",
    [XSTR_KEY_SPEND_SEC]     = "Secret spend key (64 hex)\n"
                               "empty - view-only wallet",
    [XSTR_KEY_VIEW_SEC]      = "Secret view key (64 hex)",
    [XSTR_KEY_SPEND_PUB]     = "Public spend key (64 hex)",
    [XSTR_KEY_HEX_BAD]       = "64 hex characters and a valid\n"
                               "key value are required",
    [XSTR_KEY_VIEW_ONLY]     = "View-only wallet: signing and key\n"
                               "images are not available.",

    [XSTR_CHANNEL_LINK]      = "USB (host program)",
    [XSTR_LINK_WAIT_HINT]    = "Send the file from the host program",
    [XSTR_LINK_READY]        = "File is ready.\n"
                               "Fetch it with the host program.",

    [XSTR_KB_LAYOUT]         = "Layout",
    [XSTR_KB_QWERTY]         = "QWERTY",
    [XSTR_KB_ABC]            = "ABC",
    [XSTR_WORD_START]        = "Word starts with",
    [XSTR_INPUT]             = "Input",

    [XSTR_DEBUG_LOG]         = "Debug log",
    [XSTR_ON]                = "On",
    [XSTR_OFF]               = "Off",

    [XSTR_CODE_TITLE]        = "Confirmation",
    [XSTR_CODE_PROMPT]       = "To confirm, type this number:\n\n%s",
    [XSTR_CODE_ENTER]        = "Type the number %s",
    [XSTR_CODE_WRONG]        = "Number did not match. Cancelled.",

    [XSTR_PW_TITLE]          = "Account password",
    [XSTR_PW_SET_HINT]       = "Set an account password.\n"
                               "It is asked at every power-on and,\n"
                               "together with the eFuse key, encrypts the seeds.",
    [XSTR_PW_ENTER]          = "Enter the account password",
    [XSTR_PW_REPEAT]         = "Repeat the password",
    [XSTR_PW_MISMATCH]       = "Passwords do not match",
    [XSTR_PW_WRONG]          = "Wrong password (attempt %d)",
    [XSTR_PW_LOCKED]         = "Too many attempts.\nWait %s.",
    [XSTR_PW_RULES]          = "Password: 8 to 64 characters",
    [XSTR_PW_CHANGE]         = "Change account password",
    [XSTR_PW_OLD]            = "Current password",
    [XSTR_PW_NEW]            = "New password",
    [XSTR_PW_CHANGED]        = "Password changed,\nwallets re-encrypted",
    [XSTR_PW_REQUIRED]       = "Set the account password first",

    [XSTR_WL_SET_ACTIVE]     = "Make active",
    [XSTR_WL_SHOW_ADDR]      = "Show address",
    [XSTR_WL_SHOW_VIEWKEY]   = "Show private view key",
    [XSTR_VIEWKEY_TITLE]     = "Private view key",
    [XSTR_VIEWKEY_WARN]      = "The private view key reveals every\n"
                               "incoming transaction of this wallet.\n"
                               "Show it on screen?",

    [XSTR_GAME_TITLE]        = "Minesweeper",
    [XSTR_GAME_WON]          = "You win!",
    [XSTR_GAME_LOST]         = "Boom!",
    [XSTR_GAME_MINES]        = "Mines: %d",
    [XSTR_MAIN_LOCK]         = "Lock device",
    [XSTR_WL_ADDR_TEXT]      = "Address",
    [XSTR_WL_ADDR_QR]        = "Address (QR)",
    [XSTR_WL_VK_TEXT]        = "Private view key",
    [XSTR_WL_VK_QR]          = "Private view key (QR)",
    [XSTR_WL_RENAME]         = "Rename",
    [XSTR_WL_RENAMED]        = "Wallet renamed",
    [XSTR_WL_CLOSE]          = "Close wallet",
    [XSTR_WL_VARIANT_BASE]   = "No passphrase",
    [XSTR_WL_VARIANT_PP]     = "With passphrase",
    [XSTR_WL_READY]          = "Ready for files from the PC",
    [XSTR_WL_NO_LINK]        = "PC not connected",
    [XSTR_WL_PP_MARK]        = "* - wallet with a passphrase",
    [XSTR_PP_OPEN_HINT]      = "Enter the passphrase.\n"
                               "Leave it empty to open the wallet\n"
                               "without a passphrase.",
    [XSTR_PP_WRONG]          = "Wrong passphrase",
    [XSTR_PP_UNVERIFIED]     = "Wallet made by an older firmware:\n"
                               "the passphrase cannot be verified.\n"
                               "Compare the address with Feather.",
    [XSTR_FILE_ERROR]        = "File rejected",
    [XSTR_KI_REFUSED]        = "Key image export refused",
    [XSTR_KI_CONFIRM]        = "Generate key images\n"
                               "for %u outputs?\n"
                               "(already known to the device: %u)",
    [XSTR_KI_DONE]           = "%u key images sent to the PC",
    [XSTR_TX_REFUSED]        = "The transaction cannot be signed",
    [XSTR_TX_SPENT_WARN]     = "Warning: inputs already spent by\n"
                               "a transaction signed earlier: %u.\n"
                               "If that one was broadcast,\n"
                               "this one will be rejected.",
    [XSTR_TX_OF]             = "Transaction %u of %u",
    [XSTR_TX_DONE]           = "Signed transaction\nsent to the PC",
    [XSTR_REQ_ADDR_Q]        = "The PC asks for the wallet address.\n"
                               "Send it?",
    [XSTR_REQ_VK_Q]          = "The PC asks for view-only wallet\n"
                               "data: the address and the PRIVATE\n"
                               "VIEW KEY. With it the PC sees every\n"
                               "incoming payment.",
    [XSTR_REQ_SENT]          = "Data sent to the PC",
    [XSTR_REQ_DENIED]        = "Request declined",
    // v5:change EN
    [XSTR_TX_CHANGE_ROW]     = "Change -> this wallet %u/%u",
    [XSTR_TX_CHANGE_NONE]    = "none",
    [XSTR_TX_CHANGE_ADDR]    = "Change address",
    [XSTR_TX_OWNED_BY]       = "Belongs to this wallet:\naccount %u, index %u",
    [XSTR_TX_OWN_MARK]       = "this wallet %u/%u",
    [XSTR_TX_DUMMY]          = "%u dummy output(s), 0 XMR",
    [XSTR_TX_IN_OUT]         = "Inputs / outputs",
    [XSTR_TX_HIGH_FEE_TITLE] = "High fee",
    [XSTR_TX_HIGH_FEE_BODY]  = "The fee is %s XMR: more than\n"
                               "0.01 XMR or 10%% of the amount.\n"
                               "If the change was dropped from\n"
                               "the file, it goes to the miners.\n"
                               "Sign anyway?",
    // end v5:change EN

    // v5:auth EN
    [XSTR_PW_FAILED_SINCE]   = "Failed attempts since last unlock: %d",
    [XSTR_PW_CHECKING]       = "Checking password",
    [XSTR_PW_EMPTY]          = "No password entered",
    // end v5:auth EN

    // v5:touch EN
    [XSTR_TOUCH_TEST]        = "Touch test",
    [XSTR_TOUCH_TEST_HINT]   = "Touch the crosses: the dot must sit under the finger",
    [XSTR_TOUCH_TEST_WAIT]   = "Touch the screen",
    [XSTR_CALIB_FAILED]      = "Calibration failed: taps too far from the targets. Try again.",
    // end v5:touch EN

    // v5:ui EN
    // end v5:ui EN

    // v5:game EN
    // end v5:game EN

    // v5:crash EN
    [XSTR_LAST_CRASH]        = "The previous run crashed\n"
                               "(operation %u, stage %u). Details\n"
                               "are in the PC log.",
    // end v5:crash EN

    // v6 EN
    [XSTR_PW_CORRUPT] = "The account password record is damaged\nor missing while wallets exist.\nA new password would not open them.\nSettings > Factory reset, then restore\nthe wallets from their seeds.",
    [XSTR_DICE_MIXED] = "The dice rolls were combined with the\nhardware TRNG: the seed is at least as\nstrong as the better source. It cannot\nbe recreated from the rolls alone -\nwrite the words down.",
    [XSTR_BIRTH_MONTH] = "Current year and month (2026-10)",
    [XSTR_BIRTH_MONTH_BAD] = "Type the year and month, e.g. 2026-10.\nEmpty - skip (scan from 2021).",
    [XSTR_KI_CACHE_FULL] = "Out of memory for the key image\ncache (%u outputs): %u not recorded.\nTransactions spending those outputs\nwill be refused.",
    [XSTR_KI_ROLLBACK] = "The key image cache of this wallet was\nreplaced by an older copy and was not\nloaded. Spent marks may be missing.\nExport the outputs from Feather again.",
    [XSTR_PW_STAGE_CHECK] = "Checking the password",
    [XSTR_PW_STAGE_UPGRADE] = "Strengthening the password (once)",
    [XSTR_PW_STAGE_NEW] = "Deriving the new password key",
    [XSTR_PW_STAGE_REKEY] = "Re-sealing the wallets",
    [XSTR_SEED_CAKE] = "The phrase is encrypted with a\npassphrase (Cake Wallet / Cupcake).\nEnter that passphrase\nin the next step.",
    [XSTR_PP_REQUIRED] = "This phrase needs\nits passphrase.",
    [XSTR_PP_OPEN_CAKE] = "Cake / Cupcake wallet.\nEnter the passphrase:\nit does not open without it.",
    [XSTR_WL_SD] = "SD card files",
    [XSTR_SD_TITLE] = "SD card",
    [XSTR_SD_NO_CARD] = "No card found.\nInsert a microSD card (FAT32)\nand try again.",
    [XSTR_SD_EMPTY] = "No Feather files in the card\nroot: outputs exports or\nunsigned transactions.",
    [XSTR_SD_SAVED] = "Saved to the card:\n%s",
    [XSTR_SD_OUTPUTS] = "Outputs -> key images",
    [XSTR_SD_UNSIGNED] = "Unsigned transaction",
    [XSTR_SD_DONE] = "done",
    [XSTR_SD_INSERT] = "Insert a microSD card (FAT32).\nThe file list appears by itself.",
    [XSTR_WL_SD_VK] = "View key to SD card",
    [XSTR_SD_VK_WARN] = "The file will hold the address\nand the private view key: anyone\nwho reads the card sees every\nincoming payment. Write it?",
    [XSTR_SD_VK_NONE] = "This wallet has no\nprivate view key.",
    [XSTR_PW_WEAK] = "Weak password: digits only or\none repeated character. A stolen\ndevice can guess it.\nKeep it anyway?",
    // end v6 EN
    // v9 EN
    [XSTR_USER_ADD]      = "Add account",
    [XSTR_USER_DELETE]   = "Delete this account",
    [XSTR_USER_ADD_HINT] = "The new account gets its own\npassword and its own wallets.\nNothing on the device shows\nhow many accounts there are.",
    [XSTR_USER_ADDED]    = "Account added.\nLock the device and enter\nits password to open it.",
    [XSTR_USER_FULL]     = "No room for another account.",
    [XSTR_USER_DEL_WARN] = "Delete this account and all\nof its wallets? Other accounts\nstay. If there is no other\none, only a factory reset helps.",
    [XSTR_USER_DELETED]  = "Account deleted.",
    [XSTR_PW_TAKEN]      = "This password cannot be\nused. Choose another one.",
    [XSTR_USER_NA]       = "Not available right now:\nlock and unlock the device.",
    [XSTR_ACCOUNT_NAME]  = "Account name",
    [XSTR_ACCOUNT_RULES] = "Name: 1 to 15 characters",
    [XSTR_PP_HINT]       = "Passphrase hint",
    [XSTR_PP_HINT_ASK]   = "Hint (may be empty)",
    [XSTR_PP_HINT_WARN]  = "The hint is shown before the\npassphrase is asked. Anyone\nwho opens this account sees\nit: never write the\npassphrase itself.\n\nA hint gives it away: it\nshows that the wallet has a\npassphrase wallet. Without\na hint nothing shows that.",
    [XSTR_PP_HINT_SHOW]  = "Hint: %s",
    [XSTR_PP_HINT_RULES] = "Hint: up to 31 characters",
    [XSTR_KI_STORAGE_FULL] = "Device storage is full: the\nkey image cache was not saved.\nThe result is valid; export\nall outputs again at the\nnext sync.",
    [XSTR_KI_SAVE_FAIL]  = "The key image cache was not\nsaved. The result is valid;\nexport all outputs again at\nthe next sync.",
    [XSTR_RESET_PHRASE_Q] = "The reset phrase was typed.\nErase every account and\nevery wallet?",
    [XSTR_PW_LEFT]       = "%d attempts left before the\ndevice erases everything.",
    [XSTR_CHILD_PIN]     = "Too many wrong passwords.",
    [XSTR_DEVID_TITLE]   = "Device ID",
    [XSTR_DEVID_BODY]    = "ID: %s\n\nType any phrase and the device shows an answer only this chip can give. Write down the answers to a few phrases of your own and compare them later: it shows the device has not been swapped.\nPhrases and answers have nothing to do with passwords or wallets.",
    [XSTR_DEVID_CHECK]   = "Enter a phrase",
    [XSTR_DEVID_PHRASE]  = "Phrase",
    [XSTR_DEVID_ANSWER]  = "ID: %s\n\nDevice answer:\n%s",
    [XSTR_SETG_SCREEN]   = "Screen",
    [XSTR_SETG_INPUT]    = "Keyboard and language",
    [XSTR_SETG_SECURITY] = "Security",
    [XSTR_SETG_ACCOUNT]  = "Account",
    [XSTR_SETG_FIRMWARE] = "Firmware",
    [XSTR_SETG_SYSTEM]   = "System",
    [XSTR_WIPE_PW]       = "Wipe password",
    [XSTR_WIPE_HINT]     = "Typed instead of a password at the login, it erases every account, wallet and setting at once. It looks like a fault: a password check, a memory error, a restart and a long run of errors.\nOne per device, a new one replaces the old. It can never be an account's password.\nWallets come back only from their seed phrases.",
    [XSTR_WIPE_SET]      = "Set or replace",
    [XSTR_WIPE_CLEAR]    = "Remove",
    [XSTR_WIPE_NEW]      = "Wipe password",
    [XSTR_WIPE_DONE]     = "Wipe password set.",
    [XSTR_WIPE_CLEARED]  = "Wipe password removed.",
    [XSTR_WIPE_TAKEN]    = "That is an account password.\nChoose another one.",
    [XSTR_PW_WARN_LEFT]  = "%d attempts left.\nAfter them everything on the device is erased.",
    [XSTR_PW_WARN_GO]    = "I understand",
    [XSTR_FAULT_TITLE]   = "Memory error",
    [XSTR_FAULT_RESTART] = "Flash fault (code 0x%03X).\nThe device will restart.",
    [XSTR_FAULT_FINAL]   = "Storage damaged, data could not be recovered (code 0x%04X).",
    [XSTR_FAULT_L1]      = "CRC error: sector 0x%06X",
    [XSTR_FAULT_L2]      = "Read 0x%06X: timeout, retry %d",
    [XSTR_FAULT_L3]      = "Directory damaged (block 0x%06X)",
    [XSTR_FAULT_L4]      = "Recovery 0x%06X: error %d",
    [XSTR_FAULT_L5]      = "Partition table: 0x%06X mismatch",
    [XSTR_WIPE_LIMIT]    = "Attempts before wipe",
    [XSTR_WIPE_LIMIT_Q]  = "After this many wrong passwords in a row the device erases everything (looks like a memory error). Now: %d.",
    [XSTR_WIPING]        = "Erasing the device...",
    [XSTR_WAIT_H]        = "%u h %02u min",
    [XSTR_WAIT_M]        = "%u min %02u s",
    [XSTR_WAIT_S]        = "%u s",
    [XSTR_FS_CONVERT]    = "Storage update",
    [XSTR_FS_CONVERT_NOTE] = "Once. Do not switch off.",
    [XSTR_FS_CONVERT_FAIL] = "The storage was not updated:\n%s (%u files, %u KB).\nThe device keeps working\nwith the old format.",
    [XSTR_FS_CONVERT_Q]  = "The storage of the previous\nfirmware is converted once\n(%u files, %u KB).\nDo NOT switch off for about a\nminute: a power cut now loses\nthe wallets. Seeds on paper?",
    [XSTR_FS_LATER]      = "The old storage format stays.\nThe conversion is offered\nagain at the next start.",
    [XSTR_PW_STAGE_OPEN] = "Opening the account",
    [XSTR_BUSY]          = "Please wait...",
    [XSTR_KI_LOADING]    = "Loading the key image cache",
    [XSTR_SAVING]        = "Saving",
    [XSTR_FS_LOST]       = "The storage conversion was\ninterrupted: the wallets are\nlost. Restore them from their\nseeds, or do a factory reset.",
    [XSTR_WL_NETWORK]    = "Network: %s",
    [XSTR_WL_NET_SET]    = "The wallet's network changed.\nAddresses and signatures are\nnow for %s.",
    [XSTR_CHECK_SEED]    = "Check seed",
    [XSTR_CHECK_SEED_HINT] = "Type the seed phrase of this\nwallet. The device only tells\nwhether it matches.",
    [XSTR_CHECK_SEED_OK] = "The phrase matches\nthis wallet.",
    [XSTR_CHECK_SEED_BAD] = "The phrase does NOT match\nthis wallet.",
    [XSTR_CHECK_SEED_INVALID] = "Not a valid phrase:\nthe checksum is wrong.",
    [XSTR_KI_GROWN]      = "The key image cache of this\naccount has grown to %u KB.\nIn a memory dump this size\nshows the account is real.\nSecurity is reduced: create a\nnew wallet and move the\nfunds to it.",
    [XSTR_WL_BALANCE]    = "Balance",
    [XSTR_BAL_EST]       = "~ %s XMR\nat the last sync\n(%u outputs).",
    [XSTR_BAL_UNKNOWN]   = "The amount of %u outputs is\nnot known: export all\noutputs again.",
    [XSTR_BAL_MANUAL]    = "%s XMR\n(entered by hand; replaced\nat the next sync)",
    [XSTR_BAL_NONE]      = "No outputs yet. Process an\noutputs export from Feather.",
    [XSTR_BAL_TXS]       = "Transactions",
    [XSTR_BAL_TX_NONE]   = "No signed transactions.",
    [XSTR_BAL_TX_LINE]   = "#%u  %s XMR -> %s...\nfee %s",
    [XSTR_BAL_TX_OWN]    = "#%u  to this wallet, fee %s",
    [XSTR_BAL_SET]       = "Enter by hand",
    [XSTR_BAL_ENTER]     = "Balance, XMR (e.g. 1.25)",
    [XSTR_BAL_BAD]       = "Not an amount.",
    [XSTR_BAL_CLEAR]     = "Use the estimate",
    [XSTR_SET_BALANCE]   = "Balance tracking",
    [XSTR_BAL_OFF_Q]     = "Switch balance tracking off?\nThe output amounts and the\ntransaction lists of this\naccount are erased.",
    [XSTR_JTAG_LOCK]     = "Lock firmware updates",
    [XSTR_JTAG_W1]       = "This burns eFuses: JTAG and\nthe USB/UART download mode\nare switched off for good.\nThe firmware can then NEVER\nbe updated or replaced.\nThis cannot be undone.",
    [XSTR_JTAG_W2]       = "It does not stop a programmer\nwired to the flash chip\nitself: only secure boot\ndoes that.",
    [XSTR_JTAG_W3]       = "Last warning.\nNext: the number on the\nscreen, then the account\npassword.",
    [XSTR_JTAG_DONE]     = "Done. Firmware updates and\ndebugging are locked.",
    [XSTR_JTAG_LOCKED]   = "Firmware updates are\nalready locked.",
    [XSTR_JTAG_FAIL]     = "eFuses not burned: %s",
    [XSTR_JTAG_W_NOAB] = "This firmware has no second\nslot (variant %s). Once\nlocked, it can NEVER be\nupdated safely: not by\ncable, not from an SD card.\nBEFORE locking, flash the\n%s variant (flash full).",
    [XSTR_JTAG_W_PT]     = "The partition table is old:\nno second firmware slot.\nBetter reflash the board\nfrom a computer (flash full)\nBEFORE locking: afterwards\nthe table cannot be\nupdated safely.",
    [XSTR_JTAG_W_SMALLFW] = "This firmware is built for\n%u MB, the board has %u MB.\nOnce locked, it can NEVER\nbe replaced by the %u MB\nbuild.",
    [XSTR_FW_CHECK] = "Firmware check",
    [XSTR_FW_CHECKING] = "Checking the images...",
    [XSTR_FW_CHECK_BODY] = "Running slot %s:\n%s\n\n%s\n\nflash %u MB, build %s,\ntable %s\nELF SHA-256:\n%.16s\n%.16s\n%.16s\n%.16s\nCompare with elf_sha256.txt\nof the firmware folder.",
    [XSTR_FW_OK] = "OK",
    [XSTR_FW_BAD] = "DAMAGED",
    [XSTR_FW_EMPTY] = "empty",
    [XSTR_FW_OTHER] = "Second slot %s:\n%s",
    [XSTR_FW_NOSLOT] = "No second slot",
    [XSTR_FLASH_LINE] = "flash %u MB, build %s,\ntable %s, slots %u",
    [XSTR_PT_UPDATE] = "Update partition table",
    [XSTR_PT_W1] = "The partition table is\nreplaced: %s -> %s.\nA second firmware slot\n(app1) appears, for updates\nfrom the SD card. The\nwallets are not touched:\nthe storage stays where it\nis and can only grow.",
    [XSTR_PT_W_UNLOCKED] = "The rewrite takes a fraction\nof a second. If the power\nfails right then, the device\ndoes not start until it is\nflashed by cable (flash full).\nThe wallets are kept.",
    [XSTR_PT_W_LOCKED] = "Flashing by cable is locked\n(eFuse). If the power fails\nduring the rewrite, the\ndevice can NEVER be\nrecovered. Go on only with\nthe seeds of all wallets\non paper and a reliable\npower supply.",
    [XSTR_PT_W_POWER] = "Connect reliable power\n(USB from a computer or a\ncharged battery) and leave\nthe device alone until it\nrestarts.",
    [XSTR_PT_LOW_BATT] = "Battery %d%%: too low for\nthis. Connect USB.",
    [XSTR_PT_LOCKED_OFF] = "On a device with firmware\nupdates locked this is off\nin this build\n(MW_PT_UPDATE_ON_LOCKED)\nuntil it has been tried on\nunlocked boards.\nNothing was changed.",
    [XSTR_PT_WRITING] = "Writing the table.\nDO NOT SWITCH OFF!",
    [XSTR_PT_DONE] = "The table is written and\nverified. The device\nrestarts.",
    [XSTR_PT_TEST_FAIL] = "The test write failed:\nthe table was not touched.\nUpdate it by cable\n(flash full).",
    [XSTR_PT_RESTORED] = "The new table read back\nwrong; the old one was\nwritten back and verified.\nNothing was changed.",
    [XSTR_PT_BROKEN] = "The table is damaged!\nDO NOT switch the device\noff: while it runs, flash\nit by cable (flash full).\nWith flashing locked it\ncannot be recovered once\nit is off.",
    [XSTR_FLASH_SMALLER_TITLE] = "Firmware for another board",
    [XSTR_FLASH_HDR]     = "This firmware is built for\n%u MB of flash, but the\nArduino IDE had Flash Size\n%u MB. The device stopped:\nthe settings and the\nwallets are untouched. Set\nTools > Flash Size = %u MB\n(or build with build.bat)\nand flash again.",
    [XSTR_FLASH_SMALLER] = "This firmware is built for\n%u MB, the board has %u MB.\nThe device stopped: the\nsettings and the wallets\nare untouched. Flash the\nvariant for this board:\nbuild.bat release %s.\nIt finds and moves the\nwallets of the old one.",
    [XSTR_FS_ADOPT_TITLE] = "Storage",
    [XSTR_FS_ADOPTED] = "The wallets saved by a\nfirmware for a smaller\nflash were moved into this\nlayout's storage and\nverified.",
    [XSTR_FS_FOREIGN] = "The storage does not mount.\nWallets of layout %s were\nfound but cannot be moved\nhere (the areas overlap or\nthey have more slots).\nNothing was erased. Flash\nthe %s variant back.",
    [XSTR_SET_GAME]      = "Minesweeper at start",
    [XSTR_GAME_HOWTO]    = "The device will start as\na Minesweeper game.\n\nTo reach the password screen:\n1. Step on a mine.\n2. Tap the exploded mine\n   3 times within 2 seconds\n   (buttons: select it and\n   press SELECT 3 times).\n\nRemember this: without the\ngesture there is no\npassword screen.",
    [XSTR_GAME_TURN_ON]  = "Turn on",
    [XSTR_WL_OPEN_PP]    = "Open passphrase",
    [XSTR_TXL_RECEIVED]  = "Received (newest first)",
    [XSTR_TXL_SENT]      = "* Signed on this device",
    [XSTR_TXL_ELSEWHERE] = "? Spent elsewhere",
    [XSTR_TXL_UNKNOWN]   = "? Amount unknown: %u out.",
    [XSTR_TXL_OUTS]      = "%u out.",
    [XSTR_TXL_SPENT]     = "spent",
    [XSTR_TXL_CHANGE]    = "change *",
    [XSTR_TXL_NOTX]      = "? transaction not known",
    [XSTR_TXL_LEGEND]    = "* - signed on this device\n? - the device does not know all",
    [XSTR_TXL_HINT_FULL] = "Some output amounts are not\n"
                           "known. Export ALL outputs in\n"
                           "the PC wallet (monero-wallet-cli:\n"
                           "export_outputs all FILE) and\n"
                           "give the file to the device.",
    [XSTR_KI_ALL_SAVED]   = "All saved key images",
    [XSTR_KI_SAVED_FULL]  = "The outputs file is complete:\n"
                            "all key images are included.",
    [XSTR_KI_SAVED_NONE]  = "No saved key images before\n"
                            "output #%u: only the new ones\n"
                            "were sent. A full outputs\n"
                            "export gives them all.",
    [XSTR_KI_SAVED_ADDED] = "Added %u saved key images\n"
                            "(outputs #%u-#%u).\n"
                            "Outputs before #%u are not\n"
                            "in the file.",
    [XSTR_WL_QR]            = "QR: sync / sign",
    [XSTR_QR_SCAN_TITLE]    = "QR from Feather",
    [XSTR_SCAN_PROGRESS]    = "Received: %d%%",
    [XSTR_QR_KI_TITLE]      = "Key images -> Feather",
    [XSTR_QR_SIGNED_TITLE]  = "Signed -> Feather",
    [XSTR_QR_KI_DONE]       = "%u key images shown\nas QR.",
    [XSTR_QR_TX_DONE]       = "Signed transaction\nshown as QR.",
    [XSTR_QR_NOT_INPUT]     = "Not an outputs export or an\nunsigned transaction\n(QR: %s).",
    [XSTR_BAL_PENDING]      = "Awaiting confirmation:\n%s XMR (%u outputs)",
    [XSTR_BAL_PEND_MENU]    = "Unconfirmed",
    [XSTR_PEND_ITEM]        = "#%u  %s XMR -> %s...",
    [XSTR_PEND_ITEM_OWN]    = "#%u  to this wallet",
    [XSTR_PEND_OLD]         = "Signed earlier (%u outputs)",
    [XSTR_PEND_ASK]         = "Transaction #%u was\nnot sent?\n\nIts inputs (%s XMR) go\nback into the balance. If it\nis in the chain after all,\nthe next sync shows it.",
    [XSTR_PEND_ASK_OLD]     = "These inputs (%s XMR) were\nsigned by older firmware.\nWere those transactions\nnot sent?\n\nThe inputs go back into\nthe balance.",
    [XSTR_PEND_YES]         = "Not sent",
    [XSTR_PEND_NONE]        = "No unconfirmed\ntransactions.",
    [XSTR_TXS_PENDING]      = "  [awaiting confirmation]",
    [XSTR_TXS_CONFIRMED]    = "  [in the chain]",
    [XSTR_TXS_UNSENT]       = "  [not sent]",
    [XSTR_SYNC_SETTLED]     = "Signed here: %u inputs in\nthe chain, %u not sent\n(back in the balance).",
    [XSTR_SYNC_PENDING]     = "%u inputs still await\nconfirmation: a PC that has\nseen the transaction in the\nchain confirms them.",
    [XSTR_PP_REVIEW]        = "Passphrase (%u chars):\n\"%s\"",
    [XSTR_PP_REVIEW_EMPTY]  = "The passphrase is empty.",
    [XSTR_PP_OPEN]          = "Open",
    [XSTR_BOOTONLY]         = "Flash only with BOOT",
    [XSTR_BOOTONLY_W1]      = "This burns eFuses: JTAG is\nswitched off and software can\nno longer send the chip into\nthe download mode. Flashing\nthen needs the BOOT button\nheld. This cannot be undone.",
    [XSTR_BOOTONLY_W2]      = "A USB-UART bridge that works\nBOOT and RESET by itself\n(flashing worked without the\nbutton) is the same as the\nbutton for the chip: this does\nnot stop it. Only secure boot\nstops foreign firmware.",
    [XSTR_BOOTONLY_DONE]    = "Done. Flashing needs the\nBOOT button now.",
    [XSTR_BOOTONLY_ALREADY] = "Already on.",
    [XSTR_RNG_FAULT_TITLE]  = "RNG failure",
    [XSTR_RNG_FAULT]        = "The hardware random number\ngenerator failed its self-test.\nNew wallets cannot be created.\nSigning stays safe (nonces are\nbound to the keys), but move\nthe funds to a wallet made on\na working device.",
    [XSTR_RNG_FAULT_CREATE] = "The RNG is faulty: creating a\nnew seed is blocked. Create\na wallet on a working device\nand move the funds there.",
    [XSTR_RNG_FAULT_EFUSE]  = "The RNG is faulty: the eFuse\nkey cannot be burned (it is\npermanent and would be\npredictable). The device\ncannot be set up.",
    [XSTR_SEED_WEAK_TITLE]  = "Weak seed",
    [XSTR_SEED_WEAK_HEAD]   = "This phrase does not look\nrandom:",
    [XSTR_SEED_WEAK_WORDS]  = "- repeated words or word runs",
    [XSTR_SEED_WEAK_BITS]   = "- the key has a pattern",
    [XSTR_SEED_WEAK_SMALL]  = "- the key is tiny (guessable)",
    [XSTR_SEED_WEAK_TAIL]   = "Others may know or guess it.\nImport it only to move the\nfunds to a new wallet at once.\nContinue?",
    // 2026-11: key image storage nearly full / RAM fallback
    [XSTR_KI_LOW_TITLE]     = "Storage nearly full",
    [XSTR_KI_LOW]           = "The key image storage is\nnearly full: about %u more\nfit.\nOnce it is full, new key\nimages are kept in RAM only\nuntil the wallet closes.\nBetter move the funds to a\nnew wallet and delete the\nones you no longer need.",
    [XSTR_KI_RAM_TITLE]     = "Emergency mode",
    [XSTR_KI_RAM_MODE]      = "The key images were not\nsaved: %s.\nEmergency mode: the key\nimages of this session are\nkept in RAM only.\n\nYou can sign a transfer\nnow. Closing the wallet,\nlocking or power off wipes\nthem: next time make a full\nexport outputs first. Do not\nsign one transfer twice.\nThe save is tried again at\nthe next sync.",
    [XSTR_KI_FULL_OPEN]     = "The key image storage is\nfull. New key images of this\nsession stay in RAM only:\nsync the outputs (a full\nexport outputs) before every\nsigning. Move the funds to\na new wallet.",
    [XSTR_KI_RAM_CLOSE]     = "The key images of this\nsession were not saved\n(emergency mode) and are\nwiped. Next time make a full\nexport outputs first.",
    [XSTR_KI_RAM_CLOSE_ASK] = "The key images of this\nsession are in RAM only and\nare wiped on close. Close\nthe wallet?",
    [XSTR_WL_RAM_MODE]      = "Key images: RAM only",
    [XSTR_WL_PP_CLOSE]      = "Close Wallet (no passphrase)",
    [XSTR_KI_WHY_FULL]      = "the storage is full",
    [XSTR_KI_WHY_RAM]       = "not enough RAM",
    [XSTR_KI_WHY_IO]        = "a flash memory error",
    [XSTR_KI_RAM_OPEN]      = "The saved key images were\nnot loaded (a read error or\nnot enough RAM). The file\nstays as it is: nothing in\nit is lost.\n\nEmergency mode: new key\nimages are in RAM only.\nClose and open the wallet\nagain; if that does not\nhelp, restart the device.\nBefore signing make a full\nexport outputs.",
    [XSTR_KI_LOW_RAM]       = "Little RAM left for key\nimages: about %u more fit.\nOnce RAM runs out, no new\nkey images are added.\nBetter move the funds to a\nnew wallet.",
    [XSTR_KI_FULL_OPEN_RAM] = "Not enough RAM for new key\nimages: sync the outputs (a\nfull export outputs) before\nevery signing. Move the\nfunds to a new wallet.",
    // 2026-11-28: PIN in place of the passphrase, the free space page
    [XSTR_PP_PAD_HINT]      = "Passphrase, digits",
    [XSTR_WL_PIN]           = "PIN for the passphrase",
    [XSTR_PIN_ENTER]        = "Enter the PIN",
    [XSTR_PIN_NEW]          = "New PIN (4-16 digits).\nThe old PIN is not needed.",
    [XSTR_PIN_REPEAT]       = "The same new PIN again",
    [XSTR_PIN_MISMATCH]     = "The PINs do not match:\n%u and %u digits typed.\nType the new PIN both\ntimes, not the old one.",
    [XSTR_PIN_RULES]        = "PIN: 4 to 16 digits.",
    [XSTR_PIN_INFO]         = "The PIN opens this\npassphrase wallet in place\nof the passphrase: type it\nin \"Open passphrase\" on\nthe digit pad, after a\nlock too.\n3 wrong PINs in a row\nerase the PIN: then type\nthe passphrase and set a\nnew one.",
    [XSTR_PIN_SET_NEW]      = "Set a new PIN",
    [XSTR_PIN_FORGET]       = "Remove the PIN",
    [XSTR_PIN_SET_DONE]     = "PIN saved.\n\"Open passphrase\" now\ntakes the PIN as well.\nThe passphrase still\nworks.",
    [XSTR_PIN_FORGET_ASK]   = "Remove the PIN? The\nwallet then opens with\nthe passphrase only.",
    [XSTR_PIN_FORGOTTEN]    = "PIN removed.",
    [XSTR_PIN_WRONG]        = "Wrong passphrase or PIN.\nPIN tries left: %u",
    [XSTR_PIN_ERASED]       = "3 wrong PINs in a row:\nthe PIN is erased.\nType the passphrase and\nset a new PIN.",
    [XSTR_PIN_WEAK]         = "Warning: a PIN weakens\nthe protection.\nA PIN is shorter than the\npassphrase and opens the\nwallet without it. The\nwallet's key is then\nlocked by the PIN too, not\nonly by the passphrase.\nWhoever knows the device\npassword can try 3 PINs.\nKeep the passphrase on\npaper.\nSet a PIN?",
    [XSTR_PIN_WEAK_OK]      = "Set the PIN",
    [XSTR_FREE_SPACE]       = "Free space",
    [XSTR_SPACE_SLOT]       = "Account slot\n container: %u KB\n key images: %u",
    [XSTR_SPACE_SLOT_FREE]  = "\n free: ~%u KB\n ~%u more key images",
    [XSTR_SPACE_SLOT_FULL]  = "\n no free space",
    [XSTR_SPACE_OPEN]       = "\n in this wallet: %u",
    [XSTR_SPACE_BY_RAM]     = "\n (limit now: RAM)",
    [XSTR_SPACE_UNREAD]     = "\n (container not read)",
    [XSTR_SPACE_DISK]       = "\n\nStorage (flash)\n total: %u KB\n used: %u KB\n free: %u KB\n kept for other\n accounts: %u KB",
    // 2026-11-28: firmware update from the SD card
    [XSTR_FWU_TITLE] = "Update firmware from SD",
    [XSTR_FWU_NO_SLOT] = "DANGER: one firmware\nslot (variant %s). The\nnew firmware is written\nover the running one. A\npower cut then (about a\nminute) and nothing\nstarts: cable flash only.\nNo way back. Safe:\nvariant %s (two slots).",
    [XSTR_FWU_NO_KEY] = "This firmware has no update\nkey (built without keys/).\nBuild it with build-update\nor build-secure and flash\nit by cable once.",
    [XSTR_FWU_NO_FILES] = "No firmware files on the\ncard: *.bin in the root\nor in /update.",
    [XSTR_FWU_CHECKING] = "Checking the signature.\nThe flash is not touched\nyet.",
    [XSTR_FWU_WHY_NOT_IMAGE] = "Not an ESP32-S3 firmware\n(or the file is cut).",
    [XSTR_FWU_WHY_TOO_BIG] = "The file is larger than\nthe firmware slot.",
    [XSTR_FWU_WHY_NO_SIG] = "The file is not signed.\nUse the file made by\nbuild-update (sd/ folder).",
    [XSTR_FWU_WHY_BAD_SIG] = "The signature does not\nmatch: the file is damaged\nor altered. Refused.",
    [XSTR_FWU_WHY_UNKNOWN_KEY] = "Signed with another key,\nnot this device's key.\nRefused.",
    [XSTR_FWU_WHY_NO_INFO] = "The file has no version\nand board data (firmware\nbefore 0.3.7?).",
    [XSTR_FWU_WHY_BOARD] = "Firmware for another\nboard: %s.\nThis device: %s.",
    [XSTR_FWU_WHY_LAYOUT] = "Firmware for flash layout\n%s; this device has %s.",
    [XSTR_FWU_WHY_OLDER] = "Version %s is older than\nthe installed %s.\nNo going back from SD.",
    [XSTR_FWU_WHY_SAME] = "Version %s is already\ninstalled.\nInstall it again?",
    [XSTR_FWU_WHY_EPOCH] = "This firmware is from\nbefore a security fix\n(epoch %u, needed %u).\nRefused.",
    [XSTR_FWU_WHY_USERS] = "Firmware for %u account\nslots; this device has %u.",
    [XSTR_FWU_FEWER_SLOTS] = "\nSlots: %u -> %u. Only\nsurely empty ones are\nremoved, the rest stay.",
    [XSTR_FWU_REINSTALL] = "Reinstall",
    [XSTR_FWU_CONFIRM] = "Version: %s -> %s\nBoard: %s\nKey: %s\nSHA-256 of the file:\n%s\nCompare with SHA256SUMS.",
    [XSTR_FWU_INSTALL] = "Install",
    [XSTR_FWU_WRITING] = "Writing the second slot.\nThe old firmware is not\ntouched: on a failure\nit stays.",
    [XSTR_FWU_FAIL_IO] = "Card read or flash write\nfailed. The old firmware\nis not touched.",
    [XSTR_FWU_FAIL_CHECK] = "What was written is not\nthe checked file (card\nswapped?). The slot is\ncleared, the old firmware\nis not touched.",
    [XSTR_FWU_DONE] = "Firmware written and\nverified. Restarting.\nThen log in with the\npassword: only that keeps\nthe new firmware. A\nrestart without a login\nbrings the old one back.",
    [XSTR_FWU_UPDATED] = "Firmware updated:\n%s -> %s.",
    [XSTR_FWU_ROLLED_BACK] = "The new firmware %s was\nnot confirmed (it did not\nstart, or no password\nlogin). %s runs again.",
    [XSTR_JTAG_W_NOKEY] = "This firmware has no key\nfor SD updates. Once\nlocked it cannot be\nupdated at all. First\nflash a build with a key\n(build-update) by cable.",
    [XSTR_FWU_INPLACE_GO] = "At my own risk",
    [XSTR_FWU_INPLACE_LAST] = "Last confirmation. The\nfirmware is now written\nover the running one. Do\nnot cut the power until\nthe device restarts by\nitself (about a minute).",
    [XSTR_FWU_INPLACE_READ] = "Reading the file into\nmemory and checking it.\nThe flash is not touched\nyet.",
    [XSTR_FWU_INPLACE_WRITING] = "WRITING.\nDO NOT CUT THE POWER.\nThe screen stays like\nthis until the restart\n(about a minute).",
    [XSTR_FWU_INPLACE_NOMEM] = "Not enough memory (PSRAM)\nfor the firmware copy.\nNothing was written.",
    [XSTR_FWU_INPLACE_BATT] = "Battery %d%%: writing\nover the firmware needs\nat least 50%% or USB.",
    [XSTR_ROTATION] = "Screen rotation",
    [XSTR_ROT_DEG] = "%d deg",
    [XSTR_ROT_KEEP_Q] = "Keep it like this?\nWithout an answer the\nold one returns in %d s.",
    [XSTR_ROT_KEEP] = "Keep",
    [XSTR_ROT_UNDO] = "Undo",
    [XSTR_FW_TRIAL] = "on trial",
    [XSTR_FW_NEXT] = "Next start: %s",
    [XSTR_FW_GO_NO_INFO] = "Cannot start: not\nColdPunk, or 0.3.6\nor older.",
    [XSTR_FW_GO_BOARD] = "Cannot start: built\nfor another board.",
    [XSTR_FW_GO_LAYOUT] = "Cannot start: another\nflash layout.",
    [XSTR_FW_GO_EPOCH] = "Cannot start: lower\nsecurity epoch.",
    [XSTR_FW_GO_TRIAL] = "This firmware is still\non trial: a restart\nbrings the old one back.",
    [XSTR_FW_ONCE_BTN] = "Once: %s",
    [XSTR_FW_FOREVER_BTN] = "Switch to %s",
    [XSTR_FW_ONCE_Q] = "Start firmware %s\n(slot %s) once in\nrecovery mode?\n\nAfter the password\nonly the recovery menu:\nno wallet file is read\nor changed.\n\nAny restart brings\n%s back.",
    [XSTR_FW_FMT_OLDER] = "\n\nNote: that firmware\nknows an older data\nformat and may not\nopen the accounts.",
    [XSTR_FW_ONCE_GO] = "Start",
    [XSTR_FW_FOREVER_Q] = "Firmware %s\n(slot %s) cannot\nstart once.\n\nThe switch is\nPERMANENT: back to\n%s only by an\nSD update or cable.\n\nThe old firmware will\nread and change files\nthe new one wrote. If\nthe format changed,\nthe accounts may not\nopen.\n\nHave the seeds on\npaper.",
    [XSTR_FW_FOREVER_CODE] = "Switch to the old\nfirmware for good?",
    [XSTR_RCV_TITLE] = "Recovery mode",
    [XSTR_RCV_SUB] = "Firmware %s. Wallet\nfiles are not read.",
    [XSTR_RCV_BACK] = "Back to %s",
    [XSTR_RCV_KEEP] = "Keep this firmware",
    [XSTR_RCV_KEEP_Q] = "Keep firmware %s\nfor good?\n\nIt starts working\nnormally: reads and may\nchange files the newer\nversion wrote. Back to\n%s only by an\nSD update or cable.",
    [XSTR_RCV_LEAVE] = "Leave recovery",
    [XSTR_RCV_RESTARTING] = "Restarting...",
    [XSTR_LOGO] = "Logo",
    [XSTR_LOGO_STICKER] = "Sticker",
    [XSTR_LOGO_HEART] = "Heart",
    [XSTR_LOGO_COIN] = "Round",
    [XSTR_LOGO_PUNK] = "CryptoPunks",
    [XSTR_LOGO_OWN] = "Own",
    [XSTR_LOGO_OWN_ITEM] = "Own logo...",
    [XSTR_OWNLOGO_TITLE] = "Own logo",
    [XSTR_OWNLOGO_GREET] = "Only your device shows this picture.",
    [XSTR_OWNLOGO_FROM_SD] = "Load from SD (BMP)",
    [XSTR_OWNLOGO_SHOW] = "Show",
    [XSTR_OWNLOGO_REMOVE] = "Remove",
    [XSTR_OWNLOGO_REMOVE_Q] = "Remove your own logo? The usual one is shown after a login again.",
    [XSTR_OWNLOGO_PICK] = "BMP file",
    [XSTR_OWNLOGO_NO_FILES] = "No .bmp files in the card root.\nAn uncompressed BMP works: 1, 4, 8, 16, 24 or 32 bits, up to 4096 pixels a side.",
    [XSTR_OWNLOGO_NOT_BMP] = "Not a BMP, or the file is damaged.",
    [XSTR_OWNLOGO_KIND] = "This BMP does not work: it must be uncompressed, 1, 4, 8, 16, 24 or 32 bits.",
    [XSTR_OWNLOGO_SIZE] = "The picture is empty or larger than 4096 pixels a side.",
    [XSTR_OWNLOGO_NO_MEM] = "Not enough memory for the picture.",
    [XSTR_OWNLOGO_NO_ROOM] = "Not enough room in the device storage.",
    [XSTR_OWNLOGO_NO_KEY] = "No device key (eFuse): the logo cannot be saved.",
    [XSTR_OWNLOGO_FAIL] = "The logo could not be saved.",
    [XSTR_OWNLOGO_KEEP_Q] = "This is how it looks after a login. Keep it?",
    [XSTR_OWNLOGO_KEEP] = "Keep",
};

/* ------------------------------------------------------------------ */
void mw_i18n_set(mw_lang_t lang) {
    s_lang = (lang == MW_LANG_EN) ? MW_LANG_EN : MW_LANG_RU;
}

mw_lang_t mw_i18n_get(void) { return s_lang; }

const char* mw_str(mw_str_id_t id) {
    const char* s;
    if ((unsigned)id >= (unsigned)STR_COUNT) return "?";
    s = (s_lang == MW_LANG_EN) ? S_EN[id] : S_RU[id];
    if (!s) s = S_EN[id];          /* never return NULL to LVGL */
    return s ? s : "?";
}

const char* mw_strx(mw_xstr_id_t id) {
    const char* s;
    if ((unsigned)id >= (unsigned)XSTR_COUNT) return "?";
    s = (s_lang == MW_LANG_EN) ? X_EN[id] : X_RU[id];
    if (!s) s = X_EN[id];
    return s ? s : "?";
}
