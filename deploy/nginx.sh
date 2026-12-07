setup_nginx() {
    local secret
    cat > /etc/apache2/ports.conf <<'EOF'
Listen 127.0.0.1:8080
Listen 127.0.0.1:8443 https
EOF
    a2enmod remoteip
    apache2ctl configtest
    # Changing the listening addresses requires closing Apache's old sockets.
    systemctl restart apache2

    apt-get install -y --no-install-recommends nginx
    rm -f -- /etc/nginx/sites-enabled/default
    cat > /etc/nginx/snippets/webpanel-acme.conf <<'EOF'
location ^~ /.well-known/acme-challenge/ {
    root /var/www/webpanel-acme;
    default_type text/plain;
    try_files $uri =404;
}
EOF
    # Only Nginx may reach the site vhosts with a trusted forwarding header.
    if [[ ! -s /etc/nginx/snippets/webpanel-apache.conf || ! -s /etc/webpanel/apache-proxy.conf ]]; then
        secret=$(openssl rand -hex 32)
        (umask 077; cat > /etc/nginx/snippets/webpanel-apache.conf <<EOF
proxy_set_header Host \$host;
proxy_set_header X-Forwarded-For \$remote_addr;
proxy_set_header X-Forwarded-Proto \$scheme;
proxy_set_header X-Webpanel-Proxy $secret;
proxy_http_version 1.1;
proxy_set_header Connection "";
proxy_ssl_server_name on;
proxy_ssl_name \$host;
EOF
        cat > /etc/webpanel/apache-proxy.conf <<EOF
RemoteIPHeader X-Forwarded-For
RemoteIPInternalProxy 127.0.0.1
RewriteEngine On
RewriteCond %{HTTP:X-Webpanel-Proxy} !^$secret\$
RewriteRule ^ - [F,L]
RequestHeader unset X-Webpanel-Proxy
EOF
        )
    fi
    cat > /etc/nginx/conf.d/webpanel-edge.conf <<'EOF'
server_names_hash_bucket_size 512;
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    include /etc/nginx/snippets/webpanel-acme.conf;
    location / { return 404; }
}
server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    server_name _;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_reject_handshake on;
}
EOF
    nginx -t
    systemctl enable --now nginx
    systemctl reload nginx
    touch /etc/webpanel/nginx
}

setup_nginx_panel_domain() {
    local domain=$1 email=$2
    cat > /etc/nginx/conf.d/webpanel-panel.conf <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name $domain;
    include /etc/nginx/snippets/webpanel-acme.conf;
    location / { return 301 https://$domain\$request_uri; }
}
EOF
    nginx -t
    systemctl reload nginx
    certbot certonly --webroot -w /var/www/webpanel-acme --non-interactive --agree-tos \
        --email "$email" --cert-name webpanel -d "$domain" --keep-until-expiring
    cat >> /etc/nginx/conf.d/webpanel-panel.conf <<EOF
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name $domain;
    ssl_certificate /etc/letsencrypt/live/webpanel/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/webpanel/privkey.pem;
    include /etc/nginx/snippets/webpanel-acme.conf;
    client_max_body_size 10m;
    proxy_set_header Host \$http_host;
    proxy_set_header X-Forwarded-For \$remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    location / {
        proxy_pass http://127.0.0.1:9871;
    }
    location ^~ /phpmyadmin/ {
        client_max_body_size 520m;
        proxy_pass http://127.0.0.1:9871;
    }
}
EOF
    nginx -t
    systemctl reload nginx
}
