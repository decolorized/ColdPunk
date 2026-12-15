# Сквозной прогон: ПК (Python, ../cpa1_proto.py) ↔ устройство (C, прошивка)

Код устройства из `src/transfer/cpa1_*.c` собирается в `libdev.so`, модель ПК
и канал — из `../sim.py`. Запуск из этой папки (Linux, gcc, numpy):

    S=../../../src
    gcc -O2 -shared -fPIC -DMW_HOST_BUILD=1 -I$S -o libdev.so shim.c \
        $S/transfer/cpa1_link.c $S/transfer/cpa1_fec.c $S/transfer/cpa1_modem.c \
        $S/crypto/*.c $S/hal/hal_host.c $S/hal/log.c -lm
    python3 sim_c.py near_quiet,mid,near_loss20,touch_quiet

2026-12-15 (0.3.42, v6.0: сначала вызов R «R2-D2» CALL/ANSWER, устройство
на C отвечает на уровне вызова; старт A0/C0, скорость по ступени), все ok,
0 отброшенных ACK, устройство начинает с −36 dBFS и A0:

| сценарий | время, с |
|---|---|
| touch_quiet | 65.2 |
| near_quiet | 73.9 |
| mid | 131.5 |
| near_loss20 | 90.3 |
| too_quiet | 72.9 |
| far (1,5 м) | не связались (как и раньше) |

2026-12-13 (0.3.40, рукопожатие версии 2: модель ПК вводит код устройства,
устройство проверяет его само): touch_quiet ok 49,1 с (A9), near_quiet ok
53,5 с (A7), 0 отброшенных ACK. `python3 sim_c.py touch_quiet -wrong` — ПК
вводит неверный код: `tag_dev` не сходится, ПК шлёт ABORT 9 без CONFIRM.

Результат 2026-12-12 (0.3.38, правила v4.3), все ok, 0 отброшенных ACK:

| сценарий | время, с | таймауты | макс. профиль |
|---|---|---|---|
| near_quiet | 57.9 | 0 | A7 |
| near_noisy | 70.2 | 0 | A7 |
| mid | 111.5 | 0 | A4 |
| near_tone_claps | 89.1 | 2 | A5 |
| near_loss20 | 97.8 | 14 | A7 |
| too_loud | 57.7 | 0 | A7 |
| touch_quiet | 50.3 | 0 | A9 |
| touch_office | 52.2 | 0 | A9 |
| too_quiet | 58.9 | 0 | A7 |
