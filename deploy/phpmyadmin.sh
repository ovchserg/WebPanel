#!/usr/bin/env bash
set -Eeuo pipefail
umask 022

cd -- "$(dirname -- "$0")"
source ./php-upload.sh
panel_domain=$(cat /etc/webpanel/domain)
[[ $EUID == 0 && $panel_domain =~ ^[a-z0-9.-]+$ ]]

export DEBIAN_FRONTEND=noninteractive
NEEDRESTART_MODE=l apt-get install -y --no-install-recommends --no-upgrade xz-utils php8.3-fpm php8.3-cli php8.3-mysql php8.3-mbstring php8.3-xml php8.3-zip
getent passwd webpanel-pma >/dev/null || useradd --system --user-group -M -s /usr/sbin/nologin webpanel-pma
install -d -m 0700 -o webpanel-pma -g webpanel-pma /var/lib/webpanel-phpmyadmin
install -d -m 0755 /usr/share/webpanel

version=5.2.3
release="phpMyAdmin-$version-all-languages"
app="/usr/share/webpanel/phpmyadmin-$version"
tmp=$(mktemp -d /usr/share/webpanel/.phpmyadmin.XXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
if [[ ! -f $app/index.php ]]; then
    curl -fsSL --retry 3 "https://files.phpmyadmin.net/phpMyAdmin/$version/$release.tar.xz" -o "$tmp/$release.tar.xz"
    (cd "$tmp" && printf '%s  %s\n' '57881348297c4412f86c410547cf76b4d8a236574dd2c6b7d6a2beebe7fc44e3' "$release.tar.xz" | sha256sum -c -)
    tar -xJf "$tmp/$release.tar.xz" --no-same-owner -C "$tmp"
    mv -T "$tmp/$release" "$app"
fi

key_file=/etc/webpanel/phpmyadmin-proxy.key
if [[ ! -f $key_file ]]; then
    (umask 077; openssl rand -hex 32 > "$tmp/proxy.key")
    install -m 0640 -g webpanel "$tmp/proxy.key" "$key_file"
fi
proxy_key=$(cat "$key_file")
[[ $proxy_key =~ ^[0-9a-f]{64}$ ]]

php_config=/etc/webpanel/phpmyadmin.php
if [[ ! -f $php_config ]]; then
    (umask 077; cat > "$tmp/phpmyadmin.php" <<EOF
<?php
\$cfg['blowfish_secret'] = sodium_hex2bin('$(openssl rand -hex 32)');
\$cfg['PmaAbsoluteUri'] = 'https://' . (\$_SERVER['HTTP_HOST'] ?? '$panel_domain') . '/phpmyadmin/';
\$cfg['TempDir'] = '/var/lib/webpanel-phpmyadmin';
\$cfg['Servers'][1]['auth_type'] = 'cookie';
\$cfg['Servers'][1]['host'] = 'localhost';
\$cfg['Servers'][1]['socket'] = '/var/run/mysqld/mysqld.sock';
\$cfg['Servers'][1]['AllowRoot'] = false;
EOF
    )
    install -m 0640 -g webpanel-pma "$tmp/phpmyadmin.php" "$php_config"
fi
ln -sfn "$php_config" "$app/config.inc.php"
php8.3 -l "$php_config"

cat > "$tmp/fpm.conf" <<'EOF'
[webpanel-phpmyadmin]
user = webpanel-pma
group = webpanel-pma
listen = /run/php/webpanel-phpmyadmin.sock
listen.owner = www-data
listen.group = www-data
listen.mode = 0660
pm = ondemand
pm.max_children = 4
security.limit_extensions = .php
php_admin_value[session.save_path] = /var/lib/webpanel-phpmyadmin
EOF
install -m 0644 "$tmp/fpm.conf" /etc/php/8.3/fpm/pool.d/50-webpanel-phpmyadmin.conf
configure_php_upload 8.3
systemctl enable --now php8.3-fpm

(umask 077; cat > "$tmp/apache.conf" <<EOF
Listen 127.0.0.1:9872
<VirtualHost 127.0.0.1:9872>
    ServerName $panel_domain
    RewriteEngine On
    RewriteCond %{HTTP:X-Webpanel-Backend} !=$proxy_key [OR]
    RewriteCond %{REQUEST_URI} !^/phpmyadmin/
    RewriteRule ^ - [F]

    Alias /phpmyadmin/ "$app/"
    <Directory "$app/">
        Options FollowSymLinks
        AllowOverride None
        Require all granted
        DirectoryIndex index.php
        ProxyFCGISetEnvIf "true" HTTPS "on"
        ProxyFCGISetEnvIf "true" !HTTP_X_WEBPANEL_BACKEND
        <FilesMatch "\\.php\$">
            SetHandler "proxy:unix:/run/php/webpanel-phpmyadmin.sock|fcgi://localhost/"
        </FilesMatch>
        <FilesMatch "^([.]|config[.]).*">
            Require all denied
        </FilesMatch>
    </Directory>
    <DirectoryMatch "^$app/(doc|examples|libraries|setup|sql|templates|test|vendor)(/|\$)">
        Require all denied
    </DirectoryMatch>
</VirtualHost>
EOF
)

apache_config=/etc/apache2/conf-available/webpanel-phpmyadmin.conf
if [[ -f $apache_config ]]; then cp -p "$apache_config" "$tmp/previous-apache.conf"; fi
a2enmod rewrite alias proxy proxy_fcgi
install -m 0600 "$tmp/apache.conf" "$apache_config"
a2enconf webpanel-phpmyadmin
if ! apache2ctl configtest || ! systemctl reload apache2; then
    if [[ -f $tmp/previous-apache.conf ]]; then
        install -m 0600 "$tmp/previous-apache.conf" "$apache_config"
    else
        a2disconf webpanel-phpmyadmin
    fi
    apache2ctl configtest && systemctl reload apache2
    exit 1
fi
