FROM php:8.5-fpm-alpine

# Instalacja zależności systemowych oraz rozszerzenia ZIP
# (pdo_sqlite, curl, xml, simplexml, mbstring i opcache są już wbudowane w php:8.5-fpm-alpine)
RUN apk add --no-cache \
        libzip-dev \
        zlib-dev \
    && docker-php-ext-install -j$(nproc) zip

# Konfiguracja limitów uploadu (zgodnie z client_max_body_size 100M w Nginx)
RUN { \
        echo "upload_max_filesize = 100M"; \
        echo "post_max_size = 100M"; \
        echo "memory_limit = 256M"; \
        echo "max_execution_time = 120"; \
    } > /usr/local/etc/php/conf.d/dmarc-vision.ini

WORKDIR /var/www/html

# Przygotowanie katalogu na bazę SQLite z odpowiednimi uprawnieniami dla www-data
RUN mkdir -p /var/www/html/data \
    && chown -R www-data:www-data /var/www/html/data \
    && chmod 775 /var/www/html/data

# Uruchomienie harmonogramu cron w tle (automatyczne pobieranie raportów IMAP) oraz PHP-FPM
CMD ["sh", "-c", "mkdir -p /var/www/html/data && chown -R www-data:www-data /var/www/html/data && chmod 775 /var/www/html/data && echo '* * * * * su -s /bin/sh www-data -c \"php /var/www/html/src/cron_fetch.php\"' | crontab - && crond && exec php-fpm"]
