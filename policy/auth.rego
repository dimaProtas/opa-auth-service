package auth

default allow = false

# Разрешить GET /resource, если у пользователя есть роль reader
allow {
    input.method == "GET"
    input.path == "/resource"
    some i
    input.roles[i] == "reader"
}

# Разрешить любой метод на любой путь, если у пользователя есть роль admin
allow {
    some i
    input.roles[i] == "admin"
}
