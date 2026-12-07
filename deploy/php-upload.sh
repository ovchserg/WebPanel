configure_php_upload() {
    local version=$1
    local config="/etc/php/$version/fpm/conf.d/99-webpanel-upload.ini"
    # Leave room for multipart headers around a 512 MiB file.
    printf '%s\n' 'upload_max_filesize = 512M' 'post_max_size = 520M' > "$config"
    "php-fpm$version" -t
    if systemctl is-active --quiet "php$version-fpm"; then
        systemctl reload "php$version-fpm"
    fi
}
