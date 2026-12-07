#!/usr/bin/env bash
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

die() { printf '%s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 && ( $# == 2 || ( $# == 3 && ( $3 == --prepare || $3 == --domain || $3 == --ip ) ) ) ]] ||
    die 'Использование: sudo bash install.sh IPv4 EMAIL [--ip] или sudo bash install.sh ДОМЕН EMAIL --domain|--prepare'
umask 022
mode=${3:---ip}
cd -- "$(dirname -- "$0")"
source deploy/panel-ip.sh
source deploy/nginx.sh
source deploy/php-upload.sh
if [[ $mode == --ip ]]; then valid_panel_ip "$1" || die 'Укажите корректный IPv4-адрес панели. Для домена добавьте --domain.'; fi
source /etc/os-release
case "${ID:-}:${VERSION_ID:-}:$(dpkg --print-architecture)" in
    ubuntu:24.04:amd64) apt_suite=noble ;;
    ubuntu:26.04:amd64) apt_suite=resolute ;;
    *) die 'Установщик рассчитан на Ubuntu 24.04 LTS и 26.04 LTS (amd64).' ;;
esac
[[ $(ps -p 1 -o comm=) == systemd ]] || die 'Требуется Ubuntu с systemd.'
[[ $1 =~ ^[A-Za-z0-9.-]{1,253}$ && $2 =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || die 'Проверьте адрес панели и адрес почты.'
if [[ -e /etc/webpanel/installed ]]; then die 'Панель уже установлена.'; fi
if [[ ! -e /etc/webpanel/installing ]]; then
    if dpkg-query -W -f='${Status}\n' apache2 nginx nginx-core mysql-server mysql-community-server mariadb-server 2>/dev/null | grep -q 'install ok installed'; then
        die 'Для установки нужен чистый VPS. Apache, Nginx или MySQL уже установлены.'
    fi
fi

requested_domain=${1,,}
requested_domain=${requested_domain%.}
if [[ $mode == --ip ]]; then
    addresses=$requested_domain
elif [[ $mode != --prepare ]]; then
    addresses=$(getent ahosts "$requested_domain" | awk '$2=="STREAM" && !seen[$1]++ {print $1}' | paste -sd, -) || die 'Настройте DNS-запись домена панели перед установкой.'
fi
install -d -m 0755 /etc/webpanel
if [[ -f /etc/webpanel/domain && $(cat /etc/webpanel/domain) != "$requested_domain" ]]; then die 'Продолжите установку с первоначальным адресом.'; fi
touch /etc/webpanel/installing

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export GNUPGHOME="$tmp/gnupg"
install -d -m 0700 "$GNUPGHOME"
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl gnupg golang-go

curl -fsSL https://packages.sury.org/debsuryorg-archive-keyring.deb -o "$tmp/php-keyring.deb"
dpkg -i "$tmp/php-keyring.deb"
printf 'deb [signed-by=/usr/share/keyrings/debsuryorg-archive-keyring.gpg] https://packages.sury.org/php/ %s main\n' "$apt_suite" > /etc/apt/sources.list.d/webpanel-php.list

curl -fsSL https://repo.mysql.com/RPM-GPG-KEY-mysql-2025 -o "$tmp/mysql.asc"
fingerprint=$(gpg --batch --with-colons --show-keys "$tmp/mysql.asc" | awk -F: '$1=="fpr" && !seen++ {print $10}')
[[ $fingerprint == BCA43417C3B485DD128EC6D4B7B3B788A8D3785C ]] || die 'Отпечаток ключа репозитория MySQL отличается от ожидаемого.'
gpg --batch --yes --dearmor -o "$tmp/mysql.gpg" "$tmp/mysql.asc"
install -m 0644 "$tmp/mysql.gpg" /usr/share/keyrings/webpanel-mysql.gpg
printf 'deb [arch=amd64 signed-by=/usr/share/keyrings/webpanel-mysql.gpg] https://repo.mysql.com/apt/ubuntu/ %s mysql-8.4-lts\n' "$apt_suite" > /etc/apt/sources.list.d/webpanel-mysql.list

apt-get update
install -d -m 0755 /etc/mysql/mysql.conf.d
printf '%s\n' '[mysqld]' 'bind-address=127.0.0.1' 'mysqlx-bind-address=127.0.0.1' > "$tmp/mysql.cnf"
install -m 0644 "$tmp/mysql.cnf" /etc/mysql/mysql.conf.d/99-webpanel.cnf
apt-get install -y --no-install-recommends apache2 certbot openssh-server cron sqlite3 rclone age git mysql-community-server \
    php7.4-fpm php7.4-cli php7.4-mysql php7.4-curl php7.4-gd php7.4-mbstring php7.4-xml php7.4-zip \
    php8.5-fpm php8.5-cli php8.5-mysql php8.5-curl php8.5-gd php8.5-mbstring php8.5-xml php8.5-zip
configure_php_upload 7.4
configure_php_upload 8.5

ver=$(mysql --protocol=socket --batch --skip-column-names -e 'SELECT VERSION()')
[[ $ver == 8.4.* ]] || die 'MySQL 8.4 LTS не запустился или не доступен через локальный сокет.'
systemctl restart mysql
bind=$(mysql --protocol=socket --batch --skip-column-names -e 'SELECT @@GLOBAL.bind_address, @@GLOBAL.mysqlx_bind_address')
[[ $bind == $'127.0.0.1\t127.0.0.1' ]] || die 'MySQL не применил настройки привязки к локальному интерфейсу.'
if [[ $mode == --prepare ]]; then
    if [[ ! -e /etc/webpanel/domain ]]; then systemctl disable --now apache2; fi
    php7.4 -r 'echo "PHP ", PHP_VERSION, "\n";'
    php8.5 -r 'echo "PHP ", PHP_VERSION, "\n";'
    printf 'MySQL %s\n' "$ver"
    printf '%s\n' 'Зависимости готовы. После настройки DNS запустите установщик с --domain.'
    exit 0
fi

GOENV=off GOTOOLCHAIN=local CGO_ENABLED=0 GOCACHE="$tmp/gocache" go build -buildvcs=false -trimpath -o "$tmp/webpanel" .
if [[ $mode == --ip ]]; then
    panel_domain=$requested_domain
else
    panel_domain=$(printf '%s' "$1" | "$tmp/webpanel" check-domain)
fi
panel_endpoint=$panel_domain
install -m 0755 "$tmp/webpanel" /usr/local/sbin/webpanel
getent group webpanel >/dev/null || groupadd --system webpanel
id webpanel >/dev/null 2>&1 || useradd --system -g webpanel -M -s /usr/sbin/nologin webpanel
getent group webpanel-sftp >/dev/null || groupadd --system webpanel-sftp
install -d -m 0700 /var/lib/webpanel
install -d -m 0755 /etc/webpanel/keys /etc/webpanel/jobs /srv/webpanel/sites /var/www/webpanel-acme/.well-known/acme-challenge
printf '%s\n' "$panel_domain" > /etc/webpanel/domain
chmod 0644 /etc/webpanel/domain
(umask 077; printf '%s\n' "$2" > /etc/webpanel/email; printf '%s\n' "$addresses" > /etc/webpanel/addresses)

if [[ ! -f /etc/webpanel/backup-key.txt ]]; then
    (umask 077; age-keygen -o /etc/webpanel/backup-key.txt)
fi
(umask 077; age-keygen -y /etc/webpanel/backup-key.txt > /etc/webpanel/backup-recipient.txt)

cat > /etc/webpanel/sshd-sites.conf <<'EOF'
Match Group webpanel-sftp
    ChrootDirectory /srv/webpanel/sites/%u
    AuthorizedKeysFile /etc/webpanel/keys/%u
    AuthenticationMethods publickey
    ForceCommand internal-sftp -u 0027
    DisableForwarding yes
    PermitTTY no
EOF
ssh_config=/etc/ssh/sshd_config
cp -p "$ssh_config" "$tmp/sshd_config"
if ! grep -Fxq 'Include /etc/webpanel/sshd-sites.conf' "$ssh_config"; then
    printf '\n%s\n' 'Include /etc/webpanel/sshd-sites.conf' >> "$ssh_config"
fi
install -d -m 0755 /run/sshd
if ! sshd -t || ! systemctl reload ssh.service; then
    cp -p "$tmp/sshd_config" "$ssh_config"
    die 'Ошибка проверки SSH. Исходная конфигурация восстановлена.'
fi

a2enmod ssl proxy proxy_http proxy_fcgi rewrite alias headers http2
a2dissite 000-default default-ssl
if [[ -e /etc/apache2/sites-enabled/webpanel.conf ]]; then a2dissite webpanel; fi
cat > /etc/apache2/conf-available/webpanel-acme.conf <<'EOF'
Alias /.well-known/acme-challenge/ /var/www/webpanel-acme/.well-known/acme-challenge/
<Directory /var/www/webpanel-acme/.well-known/acme-challenge/>
    Options None
    AllowOverride None
    Require all granted
</Directory>
EOF
a2enconf webpanel-acme
setup_nginx
if [[ $mode == --ip ]]; then
    panel_endpoint=$panel_domain:8888
    bash deploy/panel-ip.sh "$panel_domain" --installing
    apache2ctl configtest
    systemctl reload-or-restart apache2
else
    setup_nginx_panel_domain "$panel_domain" "$2"
fi
install -d -m 0755 /etc/letsencrypt/renewal-hooks/deploy
printf '%s\n' '#!/bin/sh' 'apache2ctl configtest && nginx -t && systemctl reload apache2 && systemctl reload nginx' > /etc/letsencrypt/renewal-hooks/deploy/50-webpanel
chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/50-webpanel

apache2ctl configtest
bash deploy/phpmyadmin.sh

install -m 0644 deploy/webpanel.service deploy/webpanel-worker.service /etc/systemd/system/
systemctl daemon-reload
admin_password=$(/usr/local/sbin/webpanel init)
systemctl enable --now apache2.service php7.4-fpm php8.5-fpm cron certbot.timer webpanel-worker.service webpanel.service
apache2ctl configtest
systemctl reload apache2
systemctl is-active --quiet nginx
systemctl is-active --quiet webpanel-worker.service
systemctl is-active --quiet webpanel.service
if [[ $mode == --ip ]]; then
    curl --noproxy '*' --fail --silent --show-error --retry 5 --retry-connrefused --retry-delay 1 --max-time 5 \
        --cacert "/etc/webpanel/ip-tls/$panel_domain/cert.pem" \
        --connect-to "$panel_endpoint:127.0.0.1:8888" "https://$panel_endpoint/" -o /dev/null
else
    curl --noproxy '*' --fail --silent --show-error --retry 5 --retry-connrefused --retry-delay 1 --max-time 5 \
        --connect-to "$panel_endpoint:443:127.0.0.1:443" "https://$panel_endpoint/" -o /dev/null
fi
touch /etc/webpanel/installed
rm -- /etc/webpanel/installing

printf '\nПанель: https://%s\nПароль администратора: %s\n' "$panel_endpoint" "$admin_password"
