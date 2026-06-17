package auth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// Claims представляет утверждения (claims) JWT
type Claims struct {
	Roles []string `json:"roles"`
	jwt.RegisteredClaims
}

// AuthMiddleware защищает маршруты с помощью OPA авторизации
type AuthMiddleware struct {
	authorizer *Authorizer
}

func NewAuthMiddleware(authorizer *Authorizer) *AuthMiddleware {
	return &AuthMiddleware{authorizer: authorizer}
}

// ErrorResponse — структурированный ответ об ошибке при несанкционированном доступе
type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func (m *AuthMiddleware) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenString := extractToken(r)
		if tokenString == "" {
			m.respondWithError(w, http.StatusUnauthorized, "Missing token", "Authorization header must contain a Bearer token")
			return
		}

		claims, err := m.validateToken(tokenString)
		if err != nil {
			m.respondWithError(w, http.StatusUnauthorized, "Invalid token", err.Error())
			return
		}

		// Подготовка входных данных для OPA
		input := Input{
			Method: r.Method,
			Path:   r.URL.Path,
			Roles:  claims.Roles,
		}

		// Запрос решения у OPA
		allowed, err := m.authorizer.IsAllowed(r.Context(), input)
		if err != nil {
			m.respondWithError(w, http.StatusInternalServerError, "Authorization error", "Internal error during authorization")
			return
		}

		if !allowed {
			m.respondWithError(w, http.StatusForbidden, "Forbidden", "You do not have permission to access this resource")
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (m *AuthMiddleware) validateToken(tokenString string) (*Claims, error) {
	// В реальном сценарии мы бы проверяли подпись, используя публичный ключ от Keycloak.
	// Для этой демонстрации мы имитируем валидацию и просто парсим claims.
	token, _, err := new(jwt.Parser).ParseUnverified(tokenString, &Claims{})
	if err != nil {
		return nil, fmt.Errorf("не удалось прочитать токен: %w", err)
	}

	claims, ok := token.Claims.(*Claims)
	if !ok {
		return nil, fmt.Errorf("некорректные утверждения токена")
	}

	return claims, nil
}

func (m *AuthMiddleware) respondWithError(w http.ResponseWriter, statusCode int, errType, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	json.NewEncoder(w).Encode(ErrorResponse{
		Error:   errType,
		Message: message,
	})
}

func extractToken(r *http.Request) string {
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		return ""
	}
	parts := strings.Split(authHeader, " ")
	if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
		return ""
	}
	return parts[1]
}
