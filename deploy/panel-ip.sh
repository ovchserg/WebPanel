#!/usr/bin/env bash

valid_panel_ip() {
    local part
    local -a octets
    [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    IFS=. read -ra octets <<< "$1"
    for part in "${octets[@]}"; do
        [[ $part == 0 || $part != 0* ]] && (( part <= 255 )) || return 1
    done
    [[ $1 != 0.0.0.0 && $1 != 255.255.255.255 ]] && (( octets[0] < 224 || octets[0] > 239 ))
}

[[ ${BASH_SOURCE[0]} == "$0" ]] || return 0
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

die() { printf '%s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 && ( $# == 1 || ( $# == 2 && $2 == --installing ) ) ]] ||
    die 'Использование: sudo bash deploy/panel-ip.sh IP'
address=$1
valid_panel_ip "$address" || die 'Укажите корректный IPv4-адрес панели.'
port=8888
settings=/etc/webpanel
endpoint=$settings/ip-address
tls=$settings/ip-tls/$address
vhost=/etc/apache2/sites-available/webpanel-ip.conf
php_config=$settings/phpmyadmin.php
[[ -s $settings/domain && -x /usr/local/sbin/webpanel ]] || die 'Сначала установите или обновите Webpanel.'
if [[ ${2:-} == --installing ]]; then
    [[ -e $settings/installing && ! -e $settings/installed ]] || die 'Начальную конфигурацию создаёт установщик.'
else
    [[ -e $settings/installed ]] || die 'Сначала завершите установку Webpanel.'
fi
if [[ -f $endpoint && $(cat "$endpoint") != "$address" ]]; then
    die 'На панели уже настроен другой IPv4-адрес.'
fi

tmp=$(mktemp -d)
enabled=0
changed=0
php_changed=0
restart_panel=0
[[ ! -e /etc/apache2/sites-enabled/webpanel-ip.conf ]] || enabled=1
[[ ! -f $vhost ]] || cp -p "$vhost" "$tmp/previous-vhost"
[[ ! -f $endpoint ]] || cp -p "$endpoint" "$tmp/previous-address"
cleanup() {
    result=$?
    if (( result != 0 && changed == 1 )); then
        set +e
        if (( enabled == 0 )); then a2dissite webpanel-ip >/dev/null; fi
        if [[ -f $tmp/previous-vhost ]]; then
            mv -fT "$tmp/previous-vhost" "$vhost"
        else
            rm -f -- "$vhost"
        fi
        if [[ -f $tmp/previous-address ]]; then
            mv -fT "$tmp/previous-address" "$endpoint"
        else
            rm -f -- "$endpoint"
        fi
        if (( php_changed == 1 )); then mv -fT "$tmp/previous-php" "$php_config"; fi
        if systemctl is-active --quiet apache2; then apache2ctl configtest && systemctl reload apache2; fi
        if (( restart_panel == 1 )); then systemctl restart webpanel.service; fi
    fi
    rm -rf -- "$tmp"
    exit "$result"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

install -d -m 0755 "$settings/ip-tls" "$tls"
if [[ ! -s $tls/cert.pem || ! -s $tls/key.pem ]]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 365 \
        -subj "/CN=$address" -addext "subjectAltName=IP:$address" -addext 'extendedKeyUsage=serverAuth' \
        -addext 'basicConstraints=critical,CA:FALSE' -keyout "$tmp/key.pem" -out "$tmp/cert.pem"
    install -m 0600 "$tmp/key.pem" "$tls/key.pem"
    install -m 0644 "$tmp/cert.pem" "$tls/cert.pem"
fi
tls_ca=$tls/cert.pem
system_ca=/etc/ssl/certs/ca-certificates.crt
if openssl verify -CAfile "$system_ca" -untrusted "$tls/cert.pem" -verify_ip "$address" "$tls/cert.pem" >/dev/null 2>&1; then
    tls_ca=$system_ca
elif ! openssl verify -CAfile "$tls_ca" -verify_ip "$address" "$tls/cert.pem" >/dev/null; then
    die 'Сертификат IP недействителен. Проверьте файлы в /etc/webpanel/ip-tls.'
fi

if [[ -f $php_config ]]; then
    cp -p "$php_config" "$tmp/previous-php"
    python3 - "$php_config" "$tmp/php.conf" "$(cat "$settings/domain")" <<'PY'
import sys
from pathlib import Path

source, target, domain = sys.argv[1:]
text = Path(source).read_text()
legacy = "$cfg['PmaAbsoluteUri'] = 'https://" + domain + "/phpmyadmin/';"
current = "$cfg['PmaAbsoluteUri'] = 'https://' . ($_SERVER['HTTP_HOST'] ?? '" + domain + "') . '/phpmyadmin/';"
if current in text:
    Path(target).write_text(text)
elif text.count(legacy) == 1:
    Path(target).write_text(text.replace(legacy, current, 1))
else:
    sys.exit("Проверьте пользовательскую настройку PmaAbsoluteUri в /etc/webpanel/phpmyadmin.php.")
PY
    php8.3 -l "$tmp/php.conf" >/dev/null
fi

cat > "$tmp/apache.conf" <<EOF
Listen $port https
<VirtualHost *:$port>
    ServerName $address:$port
    SSLEngine on
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCertificateFile $tls/cert.pem
    SSLCertificateKeyFile $tls/key.pem
    ProxyRequests Off
    ProxyPreserveHost On
    ProxyPass / http://127.0.0.1:9871/ timeout=25
    ProxyPassReverse / http://127.0.0.1:9871/
</VirtualHost>
EOF
printf '%s\n' "$address" > "$tmp/ip-address"
changed=1
install -m 0644 "$tmp/apache.conf" "$vhost"
a2ensite webpanel-ip >/dev/null
apache2ctl configtest
if [[ -f $tmp/php.conf ]] && ! cmp -s "$php_config" "$tmp/php.conf"; then
    php_changed=1
    install -m 0640 -g webpanel-pma "$tmp/php.conf" "$php_config"
fi
install -m 0644 "$tmp/ip-address" "$endpoint"

if [[ ${2:-} != --installing ]]; then
    systemctl reload apache2
    restart_panel=1
    systemctl restart webpanel.service
    curl --noproxy '*' --fail --silent --show-error --retry 5 --retry-connrefused --retry-delay 1 --max-time 5 \
        --cacert "$tls_ca" --connect-to "$address:$port:127.0.0.1:$port" "https://$address:$port/" -o /dev/null
fi
printf 'Панель: https://%s:%s/\nСертификат: %s\n' "$address" "$port" "$tls/cert.pem"
