# 🛡️ DMARC Vision

Kompletna aplikacja webowa w **PHP 8.5** do automatycznego pobierania, parsowania i analizy raportów DMARC (`.zip`, `.xml.gz`, `.xml`) z bazą danych **SQLite**, interaktywnym kalendarzem, panelem OSINT IP, modułem **Authenticator 2FA (TOTP)** oraz powiadomieniami e-mail.

---

## ✨ Główne funkcje

* **Analiza raportów DMARC (RUA / RUF):** Obsługa skompresowanych archiwów `.zip`, `.xml.gz` oraz surowych plików `.xml` z ochroną przed atakami *Path Traversal* oraz *XXE*.
* **Baza danych SQLite (WAL):** Automatyczna inicjalizacja schematu, deduplikacja raportów (SHA-256) oraz lokalne cache'owanie geolokalizacji adresów IP.
* **Automatyczny pobór z poczty (IMAP):** Wbudowany natywny klient IMAP (bez zależności od przestarzałego `ext-imap`) z harmonogramem CRON działającym w tle co 5 minut.
* **Moduł Authenticator 2FA (TOTP):** Wbudowane generowanie kodów jednorazowych zgodnych z RFC 6238 oraz obsługa logowania Webmail 2FA dla skrzynek pocztowych.
* **OSINT & Threat Intelligence:** Szybka weryfikacja podejrzanych adresów IP w **AbuseIPDB**, **WHOIS** oraz **VirusTotal**.
* **Alerty e-mail (HTML):** Automatyczne powiadomienia o wykryciu nieautoryzowanych źródeł wysyłki (`SPF=fail` / `DKIM=fail`).

---

## 🛠️ Stos technologiczny

* **Backend:** PHP 8.5 (FPM, strict types, Property Hooks, Asymmetric Visibility)
* **Serwer WWW:** Nginx (Alpine)
* **Baza danych:** SQLite 3 (tryb WAL + `busy_timeout`)
* **Konteneryzacja:** Docker & Docker Compose
* **Frontend:** HTML5, CSS3 (Dark Mode), Vanilla JS, Chart.js

---

## 📂 Struktura projektu

```text
dmarc-reports/
├── data/                   # Baza danych SQLite (ignorowana przez Git)
├── docker/
│   ├── Dockerfile          # Konfiguracja obrazu PHP 8.5-FPM + CRON
│   └── nginx.conf          # Konfiguracja serwera Nginx
├── public/
│   └── index.php           # Główny punkt wejścia i interfejs użytkownika
├── src/
│   ├── cron_fetch.php      # Skrypt cyklicznego pobierania raportów IMAP
│   ├── Database.php        # Połączenie z SQLite i automatyczne migracje
│   ├── DmarcAnalyzer.php   # Parser XML/ZIP/GZ i silnik oceny bezpieczeństwa
│   ├── DmarcReportDTO.php  # Obiekt transferu danych raportu DMARC
│   ├── ImapFetcherService.php # Natywny klient IMAP i dekoder MIME
│   ├── IpIntelligenceService.php # Geolokalizacja IP i linki OSINT
│   ├── NotificationService.php # Wysyłka alertów e-mail HTML
│   ├── ReportRepository.php # Warstwa zapytań do bazy danych
│   ├── TotpService.php     # Obsługa kodów 2FA (RFC 6238)
│   └── WebmailAuthService.php # Integracja logowania Webmail 2FA
├── docker-compose.yml      # Orkiestracja kontenerów Nginx + PHP
├── fix-permissions.sh      # Skrypt uprawnień dla instalacji bez Dockera
└── README.md               # Dokumentacja projektu
```

---

## 🚀 Uruchomienie i wdrożenie

### Opcja 1: Docker Compose (zalecane)

Aplikacja jest w pełni skonteneryzowana i uruchamia jednocześnie serwer WWW **Nginx**, silnik **PHP 8.5-FPM** oraz harmonogram **CRON** pobierający raporty IMAP w tle co 5 minut.

1. **Sklonuj repozytorium na serwer lub komputer lokalny:**
   ```bash
   git clone [https://github.com/ezcodepl/dmarc-reports.git](https://github.com/ezcodepl/dmarc-reports.git)
   cd dmarc-reports
   ```

2. **Zbuduj obrazy i uruchom kontenery w tle:**
   ```bash
   docker compose up -d --build
   ```
   *(Przy pierwszym uruchomieniu kontener automatycznie utworzy katalog `data/`, nada uprawnienia dla `www-data` i zainicjuje pustą bazę danych `data/dmarc.sqlite`).*

3. **Zweryfikuj działanie kontenerów:**
   ```bash
   docker compose ps
   ```
   Kontenery `dmarc_nginx` oraz `dmarc_php85` powinny mieć status `Up` / `running`.

4. **Otwórz panel w przeglądarce:**
   ```text
   http://localhost:8080
   ```
   *(Jeśli instalujesz na zdalnym serwerze, zamień `localhost` na adres IP lub domenę swojego serwera).*

---

### ⚙️ Pierwsza konfiguracja po uruchomieniu

1. **Ręczny import raportów:** Kliknij przycisk **Wgraj raporty (ZIP / XML)** w górnym pasku i prześlij archiwa `.zip`, `.xml.gz` lub pliki `.xml`.
2. **Automatyczne pobieranie z poczty (IMAP):**
   * Przejdź do zakładki **⚙️ Ustawienia → Skrzynki pocztowe IMAP**.
   * Podaj dane serwera IMAP (np. port `993`, szyfrowanie `SSL/TLS`), folder (domyślnie `INBOX`) oraz opcjonalny adres Webmaila do autoryzacji 2FA.
   * Kliknij **Testuj połączenie**, a następnie zapisz skrzynkę — harmonogram w tle będzie pobierał nowe raporty co 5 minut.
3. **Powiadomienia e-mail (SMTP):** W sekcji ustawień SMTP skonfiguruj adres odbiorcy alertów krytycznych (`SPF=fail` / `DKIM=fail`) i wyślij wiadomość testową.

---

### Opcja 2: Klasyczny serwer VPS / Linux (bez Dockera)

Wymagania: **PHP 8.5** (z rozszerzeniami `pdo_sqlite`, `zip`, `curl`, `xml`, `simplexml`, `mbstring`, `openssl`), serwer **Nginx** lub **Apache** oraz uprawnienia zapisu do katalogu `data/`.

1. **Skopiuj pliki do katalogu serwera WWW** (np. `/var/www/html`) i ustaw katalog główny witryny (*DocumentRoot* / `root`) na podkatalog **`public/`**.
2. **Nadaj uprawnienia dla bazy danych SQLite** za pomocą dołączonego skryptu (obsługuje Debian/Ubuntu, RHEL/AlmaLinux oraz SELinux):
   ```bash
   sudo bash /var/www/html/fix-permissions.sh
   ```
3. **Skonfiguruj cykliczne pobieranie poczty w CRON** (`crontab -e`):
   ```cron
   */5 * * * * php /var/www/html/src/cron_fetch.php >> /var/log/dmarc-cron.log 2>&1
   ```

---

### 🔄 Aktualizacja aplikacji (Docker)

Aby pobrać najnowsze zmiany z GitHuba bez utraty zgromadzonych raportów w bazie `data/dmarc.sqlite`:

```bash
git pull origin main
docker compose up -d --build
```
