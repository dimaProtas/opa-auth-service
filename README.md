# Сервис авторизации на базе OPA

HTTP-сервис на Go, демонстрирующий авторизацию с использованием Open Policy Agent (OPA) в качестве библиотеки.

## Особенности

- Интеграция OPA как библиотеки.
- Авторизация на основе JWT (с имитацией валидации).
- Ролевая модель доступа (RBAC), описанная на Rego.
- Поддержка горячей перезагрузки политик (hot-reload).
- Структурированные ответы об ошибках в формате JSON.

## Структура проекта

- `cmd/server/main.go`: Точка входа в приложение.
- `internal/auth/`: Основная логика авторизации (движок OPA и middleware).
- `policy/auth.rego`: Политики доступа на языке Rego.

## Как запустить

1. **Установите зависимости:**
   ```bash
   go mod tidy
   ```

2. **Запустите сервер:**
   ```bash
   go run cmd/server/main.go
   ```
   Сервер будет запущен на порту `:8080`.

## Тестирование

Чтобы запустить юнит-тесты:
```bash
go test ./internal/auth/... -v
```

## Примеры API

### 1. Доступ к защищенному ресурсу (роль Reader)

Сначала нужно получить токен с ролью `reader` (можно использовать инструмент типа `jwt.io` или логику из тестов).

**Mock-токен для Reader:**
`eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlcyI6WyJyZWFkZXIiXSwic3ViIjoidXNlcjEyMyJ9.some-signature`

**Команда curl:**
```bash
curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlcyI6WyJyZWFkZXIiXSwic3ViIjoidXNlcj1kX2FkZ2V0X2NvbSIsInN1YiI6InVzZXIxMjMifQ.dummy_signature" http://localhost:8080/resource
```
*(Примечание: Поскольку мы используем `ParseUnverified`, подойдет любой валидно отформатированный JWT с правильной структурой JSON.)*

### 2. Доступ к защищенному ресурсу (роль Admin)

**Mock-токен для Admin:**
`eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlcyI6WyJhZG1pbiJdLCJzdWIiOiJ1c2VyMTIzIn0.some-signature`

**Команда curl:**
```bash
curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlcyI6WyJhZG1pbiJdLCJzdWIiOiJ1c2VyMTIzIn0.dummy_signature" http://localhost:8080/resource
```

### 3. Доступ с недостаточными правами (Forbidden)

**Команда curl:**
```bash
curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlcyI6WyJyZWFkZXIiLCJzdWIiOiJ1c2VyMTIzIn0.dummy_signature" 
     -X POST http://localhost:8080/resource
```

### 4. Доступ без токена (Unauthorized)

**Команда curl:**
```bash
curl http://localhost:8080/resource
```
