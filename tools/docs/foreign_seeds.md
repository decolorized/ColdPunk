# Импорт фраз из других кошельков (0.3.33)

Кошелёк > Импорт > «Формат seed-фразы»:

- `BIP39, 12-24 слова (Trezor, Ledger, Cake, Unstoppable)` (Ledger добавлен 2026-12-04, та же версия 0.3.33)
- `Trezor Shamir, SLIP-39 (20/33 слова)`

Результат всегда сохраняется как обычный кошелёк Monero legacy (25 слов, `MW_SEED_MONERO_LEGACY`):
32 байта, уже приведённые по модулю l. Это ровно тот ключ траты, который использует исходный кошелёк,
поэтому адрес совпадает, а 25-словная фраза (её можно показать сразу после импорта) открывает тот же
кошелёк в Feather / Monero GUI / CLI. Остальная прошивка (подпись, key images, PIN/passphrase устройства)
ничего не знает о том, откуда пришёл ключ.

## Схемы (по исходному коду кошельков, 2026-12-04)

| Кошелёк | Фраза | Деривация | Ключ траты |
|---|---|---|---|
| Trezor (Monero GUI/CLI с Trezor) | BIP39 12/18/24 | seed = PBKDF2-HMAC-SHA512(фраза, "mnemonic"+passphrase, 2048); SLIP-10 **ed25519** `m/44'/128'/0'` | sc_reduce32(k) |
| Trezor Model T / Safe, Shamir | SLIP-39 20/33 слова, одна часть или несколько | master secret = SLIP-39 (сборка частей + расшифровка passphrase), он же seed для SLIP-10 ed25519 `m/44'/128'/0'` | sc_reduce32(k) |
| Cake Wallet (BIP39 Monero), Unstoppable | BIP39 12/18/24 | тот же BIP39 seed; BIP-32 **secp256k1** `m/44'/128'/0'/0/0` | k (байты как little-endian) mod l |
| Ledger (приложение Monero, Monero GUI/CLI) | BIP39 24 (12/18 тоже) | тот же BIP39 seed (passphrase Ledger в PBKDF2); тот же узел BIP-32 **secp256k1** `m/44'/128'/0'/0/0` | sc_reduce32(**keccak256**(k)) |

Ключ просмотра везде как в Monero: view = sc_reduce32(keccak256(spend)).

Источники:
- Trezor: `trezor-firmware/core/src/apps/monero/misc.py` (`get_creds`), `xmr/monero.py` (`generate_monero_keys`), `apps/monero/__init__.py` (CURVE = "ed25519", SLIP-44 128), `apps/common/mnemonic.py` (`get_seed`: для SLIP-39 seed = decrypt(master secret, passphrase)).
- Cake Wallet: `cake_wallet/cw_monero/lib/bip39_seed.dart` (`getLegacySeedFromBip39`), `monero_wallet_service.dart` (`_restoreFromBip39`: passphrase идёт в BIP39, offset Monero пустой).
- Ledger: `LedgerHQ/app-monero/src/monero_init.c` (`monero_init_private_key`: `os_derive_bip32_no_throw(CX_CURVE_SECP256K1, m/44'/128'/account'/0/0)`, затем `monero_keccak_F` + `monero_reduce` для b, и ещё раз для a).
- Unstoppable: `monero-kit-android/.../CakeWalletStyleConverter.kt` и `MoneroKit.Swift/Sources/MoneroKit/Helpers.swift` (`legacySeedFromBip39`) — та же схема, что у Cake.
- SLIP-39: `satoshilabs/slips/slip-0039.md`, эталон `trezor/python-shamir-mnemonic`.

Одна и та же BIP39-фраза даёт в Trezor, Ledger и Cake/Unstoppable три **разных** кошелька (Ledger и Cake
берут один узел, но Ledger ещё хэширует ключ keccak). Поэтому устройство спрашивает, откуда фраза,
показывает адрес и при «Нет, другая схема» снова даёт выбрать кошелёк (фраза и passphrase остаются).

Trezor Suite и Ledger Live сами Monero не показывают; кошелёк Monero на Trezor и Ledger открывают Monero GUI / CLI, номер счёта 0.
Другие номера счёта (`m/44'/128'/1'`, ...) в интерфейсе не предлагаются (функция `mw_foreign_to_legacy`
их умеет).

## Passphrase

Passphrase Trezor / BIP39 («скрытый кошелёк») вводится при импорте и сразу участвует в деривации
(BIP39: соль PBKDF2; SLIP-39: расшифровка master secret). Она не сохраняется и не связана с passphrase
этого устройства (seed offset Monero). Неверная passphrase не даёт ошибки, а даёт другой пустой кошелёк:
поэтому перед сохранением показывается адрес.

## SLIP-39 на устройстве

- Части вводятся по одной (как в Trezor). После каждой показывается: сколько групп нужно, сколько
  собрано, сколько частей в каждой начатой группе. Одна часть 1-из-1 (обычная 20-словная фраза Trezor
  Model T / Safe) завершает ввод сразу.
- Проверки: RS1024 (с «shamir» или «shamir_extendable»), нулевые биты заполнения, одинаковые ID /
  экспонента / пороги групп / длина у всех частей, одинаковый порог внутри группы, повтор части, лишняя
  часть в уже собранной группе, проверка суммы общего секрета (digest) при сборке.
- Поддержаны «extendable» копии (новые Trezor): пустая соль при расшифровке.
- Части держатся в куче (`calloc`), после сборки и при выходе затираются.

## Код

- `src/crypto/secp256k1.c/.h` — только то, что нужно BIP-32: открытый ключ (сжатый) и сложение ключей
  по модулю n. Умножение k*G без ветвлений по битам ключа.
- `src/monero/foreign_seed.c/.h` — BIP39 (проверка суммы, seed), SLIP-10 ed25519, BIP-32 secp256k1,
  `mw_foreign_to_legacy()`.
- `src/monero/slip39.c/.h` — разбор части, набор частей, сборка (GF(256)), расшифровка (Feistel, PBKDF2-SHA256).
- `src/data/wordlist_slip39_en.h` — словарь SLIP-39 (1024 слова). Словарь BIP39 English совпадает со
  словарём polyseed слово в слово, отдельной таблицы нет (`MW_WL_BIP39_EN`).
- Экраны: `flows.cpp` (`flow_import_bip39`, `flow_import_slip39`, `ask_words_ex`, `fix_phrase`),
  режим клавиатуры `MW_KB_MODE_SEED_SLIP39`.

## Проверка

`tools/test/test_foreign_seed.c` (векторы в `test_foreign_vectors.h`, генератор `gen_foreign_vectors.py`):

- secp256k1 на известных точках; SLIP-10 ed25519 test vector 1; BIP-32 test vector 1 (с обычными индексами).
- Все BIP39 векторы trezor/python-mnemonic (seed и мастер-ключ BIP-32).
- Все векторы trezor/python-shamir-mnemonic, включая неверные (кроме длин, которых устройство не принимает).
- Адреса Monero Trezor для фразы `alcohol woman abuse ...` на счетах 0, 1, 2 (из тестов trezor-firmware).
- 25-словные фразы Cake Wallet для двух BIP39-фраз на счетах 0 и 1 (из тестов cake_wallet).
- Ledger: фраза `abandon x11 about` -> секретные и открытые ключи траты и просмотра и stagenet-адрес из `app-monero/tests/monero_client/monero_cmd.py`.

Не проверено внешним вектором: адрес Monero от SLIP-39 фразы (готового вектора нет). Он собран из
проверенных частей: master secret (векторы SLIP-39) + та же деривация, что у BIP39 Trezor (векторы адресов).
Unstoppable проверен только по исходному коду (та же функция, что у Cake).
