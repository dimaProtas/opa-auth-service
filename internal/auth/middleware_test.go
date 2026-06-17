package auth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"opa-auth-service/internal/auth"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func createMockToken(roles []string) string {
	claims := auth.Claims{
		Roles: roles,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject: "user123",
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	// In a real case, we'd sign it. Here we just need it to be parsable unverified.
	t, _ := token.SignedString([]byte("secret"))
	return t
}

func TestAuthMiddleware(t *testing.T) {
	ctx := context.Background()
	policyPath := "../../policy/auth.rego"
	authorizer, err := auth.NewAuthorizer(ctx, policyPath)
	if err != nil {
		t.Fatalf("failed to create authorizer: %v", err)
	}

	middleware := auth.NewAuthMiddleware(authorizer)

	nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tests := []struct {
		name           string
		method         string
		path           string
		token          string
		expectedStatus int
	}{
		{
			name:           "Admin access any method",
			method:         "DELETE",
			path:           "/resource",
			token:          "Bearer " + createMockToken([]string{"admin"}),
			expectedStatus: http.StatusOK,
		},
		{
			name:           "Reader access GET resource",
			method:         "GET",
			path:           "/resource",
			token:          "Bearer " + createMockToken([]string{"reader"}),
			expectedStatus: http.StatusOK,
		},
		{
			name:           "Reader access POST resource (denied)",
			method:         "POST",
			path:           "/resource",
			token:          "Bearer " + createMockToken([]string{"reader"}),
			expectedStatus: http.StatusForbidden,
		},
		{
			name:           "No roles (denied)",
			method:         "GET",
			path:           "/resource",
			token:          "Bearer " + createMockToken([]string{}),
			expectedStatus: http.StatusForbidden,
		},
		{
			name:           "Missing token (unauthorized)",
			method:         "GET",
			path:           "/resource",
			token:          "",
			expectedStatus: http.StatusUnauthorized,
		},
		{
			name:           "Invalid token (unauthorized)",
			method:         "GET",
			path:           "/resource",
			token:          "Bearer invalid.token.here",
			expectedStatus: http.StatusUnauthorized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, nil)
			if tt.token != "" {
				req.Header.Set("Authorization", tt.token)
			}
			rr := httptest.NewRecorder()

			handler := middleware.Handler(nextHandler)
			handler.ServeHTTP(rr, req)

			if rr.Code != tt.expectedStatus {
				t.Errorf("%s: expected status %v, got %v", tt.name, tt.expectedStatus, rr.Code)
			}
		})
	}
}
