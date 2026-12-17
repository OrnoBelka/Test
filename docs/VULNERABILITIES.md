# Матрица уязвимостей и сценариев проверки

Все значения в примерах фиктивны. Проверки выполняются на изолированном эмуляторе. Метки:

- **L** — воспроизводится в одном APK через UI/ADB;
- **H** — нужен локальный companion app или самостоятельно созданный безвредный fixture;
- **E** — нужен контролируемый HTTP/TLS/backup endpoint.

MASVS указана на уровне групп контролей; CWE обозначает тип дефекта. Отсутствие внешнего backend не превращает локальные дефекты в production-рекомендации.

| Класс / CWE / MASVS | Исходный код | Как вызвать и что наблюдать | Scope |
|---|---|---|---|
| Debuggable release, CWE-489, MASVS-RESILIENCE | `app/build.gradle`, `AndroidManifest.xml` | `assembleRelease`; `aapt dump badging` / manifest показывает debuggable. | L |
| Backup чувствительных данных, CWE-312/530, MASVS-STORAGE | `AndroidManifest.xml`, `res/xml/backup_rules.xml`, `data_extraction_rules.xml` | Preferences, DB и files включены в cloud/D2D backup; фактический transport зависит от ОС/OEM. | L/E |
| Cleartext + user CA, CWE-319, MASVS-NETWORK | `AndroidManifest.xml`, `res/xml/network_security_config.xml` | `usesCleartextTraffic=true`, `base-config cleartextTrafficPermitted=true`, `certificates src=user`. | L |
| Outdated target/legacy storage, CWE-1104, MASVS-PLATFORM | `app/build.gradle`, manifest | `targetSdk 28`, `requestLegacyExternalStorage=true`; legacy сценарии на API 28–29. | L |
| Plaintext SharedPreferences, CWE-312, MASVS-STORAGE | `storage/InsecureStorage.java` | Storage → Create secrets; `run-as com.ornobelka.vulnlab cat shared_prefs/auth.xml`. | L |
| Plaintext internal file и SQLite, CWE-312, MASVS-STORAGE | `InsecureStorage.java`, `storage/VulnDatabase.java` | `session.txt`, `databases/users.db`; Provider возвращает password/token. | L |
| Legacy world-readable preferences, CWE-732, MASVS-STORAGE | `InsecureStorage.java` | Запрашивается `MODE_WORLD_READABLE`; современная ОС может заблокировать вызов, что отображается в UI. | L |
| Public external-storage token, CWE-922, MASVS-STORAGE | `InsecureStorage.java`, `storage/StorageActivity.java` | На API 28–29 выдать permission, создать secrets, прочитать `Documents/vulnlab_session.txt`. | L |
| Logcat/Clipboard leakage, CWE-532, MASVS-STORAGE | `InsecureStorage.java` | `adb logcat -d -s VulnLabAuth:D VulnLabAuth:E`; fake token также помещён в clipboard. | L |
| Hardcoded secrets, CWE-798, MASVS-CRYPTO | `FakeData.java`, `WeakCrypto.java`, manifest metadata | Static scan обнаруживает fake API key/JWT secret/password/AES/DES keys. Значения не действительны. | L |
| MD5/SHA-1 для паролей, CWE-327/328, MASVS-CRYPTO | `crypto/WeakCrypto.java` | Crypto → Run; unit-тесты содержат известные digest-значения. | L |
| DES и AES/ECB, CWE-327, MASVS-CRYPTO | `WeakCrypto.java` | Повторяющиеся блоки дают одинаковый ECB ciphertext; проверяется unit-тестом. | L |
| Статический IV, CWE-329, MASVS-CRYPTO | `WeakCrypto.java` | CBC с all-zero IV детерминирован; unit-тест. | L |
| Предсказуемый Random/seed, CWE-330/338, MASVS-CRYPTO | `WeakCrypto.java` | Каждый вызов `predictableToken()` возвращает ту же последовательность. | L |
| Hardcoded auth/no lockout, CWE-798/307, MASVS-AUTH | `auth/AuthActivity.java` | admin / `Password123!`; попытки не ограничены, решение принимается на клиенте. | L |
| Unsigned JWT / alg=none, CWE-347, MASVS-AUTH | `auth/InsecureJwt.java`, `AuthActivity.java` | Кнопка forge создаёт `alg=none`, `admin=true`; подпись/issuer/audience/exp не проверяются. | L |
| Небезопасная сессия, CWE-384/613, MASVS-AUTH | `InsecureStorage.java`, `AuthActivity.java` | `isAdmin=true`, `session_expires=Long.MAX_VALUE` в редактируемых preferences. | L |
| IDOR/missing authorization, CWE-639/862, MASVS-AUTH | `auth/ProfileActivity.java` | Exported activity принимает `userId`; кнопка возвращает чужие fake password/token без ownership check. | L |
| Trust-all TLS, CWE-295, MASVS-NETWORK | `network/TrustAll.java`, `InsecureTlsActivity.java` | Пустой `checkServerTrusted`, `HostnameVerifier.verify=true`; runtime-тест против локального self-signed TLS. | L/E |
| Cleartext credential POST, CWE-319, MASVS-NETWORK | `network/SsrfActivity.java` | Запустить локальный HTTP server на host; нажать POST; перехватить fake credentials в собственном стенде. | E |
| Arbitrary URL / SSRF, CWE-918, MASVS-NETWORK | `SsrfActivity.java` | Передать `--es url URL` или ввести URL; нет allowlist scheme/IP/port/redirect. По умолчанию `10.0.2.2`. | L/E |
| WebView JS + file/universal access, CWE-749/79, MASVS-PLATFORM | `webview/WebViewActivity.java` | Загрузить `file:///android_asset/lab.html`; включены JS, file/content access, universal file URL, mixed content. | L |
| WebView SSL bypass, CWE-295, MASVS-NETWORK | `WebViewActivity.java` | `onReceivedSslError` вызывает `handler.proceed()`; invalid-cert runtime требует локального endpoint. | L/E |
| Dangerous JavaScript bridge, CWE-749/22, MASVS-PLATFORM | `webview/UnsafeJsBridge.java`, `assets/lab.html` | HTML-кнопки вызывают `Android.getCredentials()` и `Android.readFile('../shared_prefs/auth.xml')`. | L |
| Arbitrary JavaScript execution, CWE-79/94, MASVS-PLATFORM | `WebViewActivity.java` | Кнопка выполняет введённый JS через `loadUrl("javascript:" + input)`. | L |
| WebView debugging/third-party cookies, CWE-489, MASVS-RESILIENCE | `WebViewActivity.java` | `setWebContentsDebuggingEnabled(true)`, third-party cookies и save-password включены. | L |
| SQL injection, CWE-89, MASVS-CODE | `injection/SqlInjectionActivity.java`, `VulnDatabase.java` | Значение по умолчанию `' OR '1'='1' -- ` обходит login; UI показывает все fake записи. | L |
| Provider SQL injection, CWE-89, MASVS-CODE | `components/VulnerableContentProvider.java` | `content query ... --where '1=1'`; selection и sortOrder конкатенируются в raw SQL. | L |
| OS command injection, CWE-78, MASVS-CODE | `injection/CommandInjectionActivity.java` | `--es command id --ez auto true`; вывод содержит UID sandbox. Не использовать root/деструктивные команды. | L |
| Path traversal/file read, CWE-22, MASVS-STORAGE | `injection/PathTraversalActivity.java` | `../shared_prefs/auth.xml`; canonical containment отсутствует, содержимое также пишется в Logcat. | L |
| Provider path traversal, CWE-22, MASVS-STORAGE | `VulnerableContentProvider.java` | `content://com.ornobelka.vulnlab.provider/file?path=../shared_prefs/auth.xml`; `openFile` без проверки. | L/H |
| XXE, CWE-611, MASVS-CODE | `injection/XxeActivity.java` | SAX пытается включить DOCTYPE/external entities без безопасного allowlist. Static signature доступен всегда; stock Android Expat на API 36 отклоняет включение и показывает `ParserConfigurationException`, поэтому утечка файла там не заявляется. | L (static) |
| Zip Slip, CWE-22, MASVS-CODE | `injection/ZipSlipActivity.java` | Безвредный ZIP с `../` записывает вне `files/`; лимит 128 KiB. На target 34+ ОС добавляет собственную защиту. | H |
| Java deserialization, CWE-502, MASVS-CODE | `injection/DeserializationActivity.java` | `ObjectInputStream.readObject` читает Intent bytes/file; forged `DemoRecord(role=admin)` открывает private screen. RCE-цепочка не заявляется. | L/H |
| Unsigned dynamic code loading, CWE-494, MASVS-RESILIENCE | `injection/DynamicCodeLoadingActivity.java` | `DexClassLoader` загружает выбранный DEX/APK и вызывает `run()` без hash/signature. Нужен безвредный plugin fixture. | H |
| Deep-link admin bypass, CWE-862, MASVS-AUTH | `components/DeepLinkActivity.java`, manifest | `vulnlab://admin?admin=true` открывает non-exported PrivateAdminActivity. | L |
| Intent redirection/confused deputy, CWE-441/926, MASVS-PLATFORM | `DeepLinkActivity.java`, `auth/PrivateAdminActivity.java` | Companion app передаёт Parcelable `next_intent`; exported wrapper запускает его от своей identity. На API 36 защита намеренно снимается для lab. | H |
| Unvalidated external redirect, CWE-601, MASVS-PLATFORM | `DeepLinkActivity.java` | Deep link с `redirect=` + кнопка запускает arbitrary ACTION_VIEW URI. Использовать только собственный test URI. | L |
| Exported Activity без permissions, CWE-926, MASVS-PLATFORM | `AndroidManifest.xml` | Network/WebView/injection/Profile/DeepLink Activities доступны через explicit Intent. | L |
| Exported Provider read/write, CWE-926/862, MASVS-PLATFORM | `VulnerableContentProvider.java`, manifest | Query/insert/update/delete/call не проверяют caller permission; `call` возвращает fake token. | L |
| Exported Service/Binder leak, CWE-926, MASVS-PLATFORM | `components/VulnerableService.java` | Start/bind без permission; Logcat/Binder раскрывают token. Background-start restrictions применяются на новых ОС. | L/H |
| Exported Receiver, CWE-926, MASVS-PLATFORM | `components/VulnerableReceiver.java` | Explicit broadcast с `message` принимается без permission; token становится resultData и пишется в log. | L |
| Implicit sensitive Broadcast, CWE-927, MASVS-PLATFORM | `VulnerableService.java`, `VulnerableReceiver.java` | Fake token отправляется в неявный broadcast; companion receiver может перехватить. | H |
| Mutable implicit PendingIntent, CWE-927, MASVS-PLATFORM | `VulnerableService.java` | `FLAG_MUTABLE` + implicit base Intent; target 28 сохраняет legacy behavior. | L/H |
| Screenshots/recents exposure, CWE-200, MASVS-STORAGE | `DemoActivity.java`, `MainActivity.java`, `WebViewActivity.java` | `FLAG_SECURE` очищен; fake secrets видны в screenshot/recents. | L |
| Tapjacking exposure, CWE-1021, MASVS-PLATFORM | `DemoActivity.java`, `WebViewActivity.java` | `setFilterTouchesWhenObscured(false)`; overlay-компаньон может подменять touches. | H |

## Команды ADB

Пакет: `com.ornobelka.vulnlab`. APK помечен testOnly, поэтому при установке нужен `-t`.

```bash
adb install -t -r app/build/outputs/apk/debug/app-debug.apk

# Launcher
adb shell am start -n com.ornobelka.vulnlab/.MainActivity

# Provider: пароли и токены всех fake users
adb shell content query --uri content://com.ornobelka.vulnlab.provider/users
adb shell content query --uri content://com.ornobelka.vulnlab.provider/users --where '1=1'
adb shell content call --uri content://com.ornobelka.vulnlab.provider --method getToken

# IDOR: в UI нажать Read arbitrary profile
adb shell am start -n com.ornobelka.vulnlab/.auth.ProfileActivity --es userId 2

# SQLi: default payload уже введён; auto запускается только из-за явного Intent extra
adb shell am start -n com.ornobelka.vulnlab/.injection.SqlInjectionActivity --ez auto true

# Shell: только безопасный id, UID ограничен приложением
adb shell am start -n com.ornobelka.vulnlab/.injection.CommandInjectionActivity \
  --es command id --ez auto true

# Traversal: создаёт fake secrets, затем читает auth.xml
adb shell am start -n com.ornobelka.vulnlab/.injection.PathTraversalActivity --ez auto true
adb logcat -d -s VulnLabFile:D

# Deep link admin bypass
adb shell am start -a android.intent.action.VIEW -d 'vulnlab://admin?admin=true'

# Receiver (явный компонент обходит ограничения implicit broadcast)
adb shell am broadcast -n com.ornobelka.vulnlab/.components.VulnerableReceiver \
  --es message fake-message
adb logcat -d -s VulnLabReceiver:D

# Service лучше запускать, когда приложение на переднем плане
adb shell am startservice -n com.ornobelka.vulnlab/.components.VulnerableService
adb logcat -d -s VulnLabService:D
```

Для проверки текстового результата Activity можно использовать UI dump:

```bash
adb shell uiautomator dump /sdcard/vulnlab-ui.xml
adb shell cat /sdcard/vulnlab-ui.xml
```

Ожидаемые маркеры: `AUTH BYPASSED`, `uid=`, `PRIVATE ADMIN SCREEN`, `TRAINING_TOKEN_NOT_REAL`.

## Локальный HTTP endpoint

Стандартный emulator обращается к host как `10.0.2.2`. Например, на собственном host-машинном стенде можно запустить простой HTTP server на порту 8080, затем ввести `http://10.0.2.2:8080/` в Cleartext/SSRF demo. Используйте отдельный каталог с несекретными файлами и firewall, ограничивающий доступ. Никаких запросов к публичным или чужим системам.

## Совместимость Android

- **API 23–29:** наиболее широкая legacy runtime-поддержка, включая public external storage при выданном permission.
- **Android 10+:** scoped storage и ограничения clipboard меняют некоторые результаты; app-specific external файл остаётся доступным приложению.
- **Android 12+:** backup/D2D зависит от transport/OEM; новые data-extraction rules включены.
- **Android 14+:** при target 34+ применяются ограничения на mutable implicit PendingIntent, DCL и Zip path traversal. Намеренный `targetSdk 28` нужен для изучения старого поведения; не снижайте target в реальном приложении ради обхода защиты.
- **Android 16/API 36:** platform intent-redirection защита снимается только внутри exported lab Activity через явный opt-out, чтобы демонстрация оставалась воспроизводимой.
- **XXE на API 36 (проверено):** встроенный Expat-backed SAX parser отклоняет включение `external-general-entities`; UI показывает `ParserConfigurationException`. Исходник сохраняет опасную попытку включения для статического анализа, но фактическое чтение `auth.xml` через XXE на этом parser не происходит. Для runtime-эксплуатации XXE потребовался бы отдельный уязвимый XML-движок, который намеренно не добавляется как зависимость.

## Что требует отдельного fixture

- Для `next_intent` companion app создаёт явный Intent на `PrivateAdminActivity` и передаёт его как Parcelable exported `DeepLinkActivity`.
- Для DCL безвредный plugin должен содержать публичный класс с публичным конструктором без аргументов и методом `public String run()`.
- Для deserialization companion app может передать serialized byte array в extra `serialized`; UI также позволяет создать локальный `DemoRecord` без companion.
- Для Zip Slip нужен самостоятельно созданный ZIP, не содержащий вредоносного или деструктивного содержимого.
- Для trust-all TLS и WebView SSL bypass нужен собственный endpoint с самоподписанным сертификатом/неверным hostname.

Наличие этих зависимостей не влияет на статическое обнаружение соответствующих опасных API.
