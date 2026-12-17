# VulnLab — намеренно уязвимое Android-приложение

> **ОПАСНО: только для изолированного эмулятора или выделенного тестового устройства.**
> Это учебный стенд для проверки статического и динамического анализа. В приложении намеренно реализованы уязвимости. Не используйте его в production, не добавляйте реальные учётные данные и не устанавливайте на личное устройство.

Приложение написано на Java и использует только Android/Java platform API. Сторонних runtime-зависимостей нет, поэтому результаты анализа не смешиваются с уязвимостями OkHttp, AndroidX и других библиотек. Все логины, токены и ключи — фиктивные строки, не связанные с реальными сервисами.

`android:testOnly="true"` дополнительно ограничивает назначение APK: установка выполняется через ADB/Android Studio с флагом `-t`.

## Покрытие

- небезопасный manifest, backup, cleartext, пользовательские CA, debuggable/testOnly;
- plaintext SharedPreferences, SQLite, внутренние и внешние файлы;
- утечки в Logcat, Clipboard, exported IPC и implicit Broadcast;
- MD5, SHA-1, DES, AES/ECB, статический IV, предсказуемые токены;
- hardcoded credentials, unsigned `alg=none` JWT, client-side admin bypass, IDOR;
- trust-all TLS, permissive HostnameVerifier, arbitrary URL/SSRF;
- небезопасный WebView, JavaScript bridge, mixed content, SSL error bypass;
- SQL injection, command injection, path traversal, XXE, Zip Slip;
- Java deserialization, unsigned `DexClassLoader`, Intent redirection;
- exported Activity/Service/Receiver/Provider без защиты permissions;
- mutable implicit PendingIntent, разрешение скриншотов и tapjacking.

Полная матрица с файлами, CWE/MASVS и ожидаемыми результатами: [docs/VULNERABILITIES.md](docs/VULNERABILITIES.md).

## Требования

- JDK 17 или совместимый новый JDK (проверялся JDK Android Studio);
- Android SDK Platform 36 и Build Tools 35+;
- Gradle wrapper уже включён в репозиторий и использует Gradle 8.13;
- для legacy runtime-проверок рекомендуется эмулятор API 28–29; приложение также собирается для современных устройств.

Конфигурация: `minSdk 23`, намеренно устаревший `targetSdk 28`, `compileSdk 36`, AGP 8.13.2.

## Сборка

macOS с Android Studio в стандартном расположении:

```bash
export JAVA_HOME="/Applications/Android Studio.app/Contents/jbr/Contents/Home"
export ANDROID_HOME="$HOME/Library/Android/sdk"
./gradlew :app:assembleDebug :app:assembleRelease
```

Артефакты (не коммитятся в Git):

```text
app/build/outputs/apk/debug/app-debug.apk
app/build/outputs/apk/release/app-release.apk
```

Release тоже намеренно debuggable и подписан общеизвестным debug-ключом. Это уязвимость стенда, а не рекомендуемая конфигурация.

## Установка и запуск

```bash
adb devices
adb install -t -r app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n com.ornobelka.vulnlab/.MainActivity
```

Главный экран открывает отдельную страницу для каждой группы уязвимостей. Сетевые запросы, shell-команды, распаковка и загрузка DEX не запускаются автоматически: требуется кнопка или явный тестовый Intent. По умолчанию сетевые адреса указывают на `10.0.2.2`, то есть на host-машину при использовании стандартного Android Emulator.

## Тесты и Lint

```bash
./gradlew :app:testDebugUnitTest
./gradlew :app:lintDebug
```

Unit-тесты подтверждают работоспособность намеренно слабых алгоритмов; они не являются тестами безопасности. Lint настроен с `abortOnError false`, чтобы отчёты создавались, несмотря на ожидаемые находки. Не отключайте найденные правила глобально: предупреждения являются частью результата проверки.

Отчёты:

```text
app/build/reports/tests/testDebugUnitTest/index.html
app/build/reports/lint-results-debug.html
app/build/reports/lint-results-debug.sarif
```

## Быстрые безопасные PoC

```bash
# Утечка всех фиктивных пользователей через exported Provider
adb shell content query --uri content://com.ornobelka.vulnlab.provider/users

# Deep-link admin bypass: открывается PrivateAdminActivity
adb shell am start -a android.intent.action.VIEW \
  -d 'vulnlab://admin?admin=true'

# SQL injection с заранее заполненным безопасным payload
adb shell am start -n com.ornobelka.vulnlab/.injection.SqlInjectionActivity \
  --ez auto true

# Command injection: только id в sandbox приложения
adb shell am start -n com.ornobelka.vulnlab/.injection.CommandInjectionActivity \
  --es command id --ez auto true

# Path traversal: содержимое появляется в UI и Logcat
adb shell am start -n com.ornobelka.vulnlab/.injection.PathTraversalActivity \
  --ez auto true
adb logcat -d -s VulnLabFile:D
```

Остальные сценарии и ограничения Android 12–16 описаны в [docs/VULNERABILITIES.md](docs/VULNERABILITIES.md).

## Границы стенда

Проект не претендует на буквальное покрытие всех существующих CVE, 0-day, OEM/ядра, native C/C++ и серверных уязвимостей. Это широкий набор типовых классов OWASP/MASVS/CWE в одном исходном коде. Некоторые runtime-проверки требуют локального companion app, тестового DEX/ZIP или контролируемого HTTP/TLS endpoint; такие требования явно отмечены в матрице. Вредоносные payload, реальные секреты и автоматическая эксфильтрация не включены.
