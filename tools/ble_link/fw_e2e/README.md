# Сквозной прогон BLE: ПК (Python, ../cpb1_client.py) ↔ устройство (C, прошивка)

Код устройства `src/transfer/cpb1_link.c` (с `link.c` и крипто) собирается в
`libdev.so`; радио нет, кадры GATT передаются напрямую. Запуск из этой папки
(Linux, gcc, Python 3):

    S=../../../src
    gcc -O2 -shared -fPIC -DMW_HOST_BUILD=1 -I$S -o libdev.so shim.c \
        $S/transfer/cpb1_link.c $S/transfer/link.c $S/crypto/*.c \
        $S/hal/hal_host.c $S/hal/log.c -lm
    python3 e2e_c.py

Сценарии: MTU 23 (GET 3000), MTU 247 (PUT 150000, GET 250000), имя без ID,
чужое имя (ошибка 3), «Не совпадает» на устройстве (4), неверный код на ПК (8).
Результат 2026-12-12 (0.3.39): все ok.
