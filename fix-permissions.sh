#!/usr/bin/env bash
set -e

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="${APP_DIR}/data"

# Automatyczne wykrycie użytkownika serwera WWW (www-data, apache, nginx, http)
WEB_USER=""
for candidate in www-data apache nginx http; do
    if id "$candidate" >/dev/null 2>&1; then
        WEB_USER="$candidate"
        break
    fi
done

if [ -z "$WEB_USER" ]; then
    WEB_USER="$(ps -eo user,comm | grep -E 'php-fpm|apache2|httpd|nginx' | grep -v '^root' | awk '{print $1}' | head -n 1)"
fi

if [ -z "$WEB_USER" ]; then
    WEB_USER="www-data"
fi

echo "[DMARC Vision] Katalog aplikacji: ${APP_DIR}"
echo "[DMARC Vision] Wykryty użytkownik serwera WWW: ${WEB_USER}"

mkdir -p "${DATA_DIR}"
chown -R "${WEB_USER}:${WEB_USER}" "${DATA_DIR}"
chmod 775 "${DATA_DIR}"

if compgen -G "${DATA_DIR}/*.sqlite*" > /dev/null; then
    chmod 664 "${DATA_DIR}"/*.sqlite*
fi

# Obsługa SELinux (jeśli włączony na RHEL/CentOS/AlmaLinux/Rocky/Fedora)
if command -v chcon >/dev/null 2>&1 && command -v getenforce >/dev/null 2>&1; then
    if [ "$(getenforce)" != "Disabled" ]; then
        echo "[DMARC Vision] Ustawianie kontekstu SELinux (httpd_sys_rw_content_t) dla ${DATA_DIR}..."
        chcon -R -t httpd_sys_rw_content_t "${DATA_DIR}" || true
    fi
fi

echo "[DMARC Vision] Uprawnienia katalogu i bazy SQLite zostały poprawnie skonfigurowane!"
ls -la "${DATA_DIR}"
