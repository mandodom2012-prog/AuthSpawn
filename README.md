# AuthSpawn 2.0.0

Plugin logowania dla Paper 1.21.11 / Java 21.

## Komendy
- `/register <hasło> <powtórz>` — rejestracja (hasło 8–64 znaki).
- `/login <hasło>` — logowanie.
- `/spawn register` — ustawienie miejsca oczekiwania na logowanie.
- `/lobbyset` — ustawienie lobby po zalogowaniu.

Konta są przechowywane w osobnych plikach YAML. Hasła są haszowane PBKDF2-HMAC-SHA256 z losową solą.

FastLogin 1.12 jest obsługiwany przez refleksyjny hook AuthPlugin. ProtocolLib jest opcjonalną zależnością miękką; kod nie korzysta bezpośrednio z jego API.

## Budowanie
Wymaga JDK 21 i Gradle 8.10+: `gradle build`. JAR pojawi się w `build/libs/`.

## Uwaga
Integracja FastLogin wymaga testu na serwerze z konkretną konfiguracją FastLogin. Projekt nie jest jeszcze zweryfikowany w środowisku produkcyjnym.

CI build workflow configured.
