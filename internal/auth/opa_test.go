package auth_test

import (
	"context"
	"opa-auth-service/internal/auth"
	"testing"
)

func TestRegoPolicy(t *testing.T) {
	ctx := context.Background()
	policyPath := "../../policy/auth.rego"
	authorizer, err := auth.NewAuthorizer(ctx, policyPath)
	if err != nil {
		t.Fatalf("failed to create authorizer: %v", err)
	}
// ...

	tests := []struct {
		name     string
		input    auth.Input
		expected bool
	}{
		{
			name: "GET /resource with reader role",
			input: auth.Input{
				Method: "GET",
				Path:   "/resource",
				Roles:  []string{"reader"},
			},
			expected: true,
		},
		{
			name: "POST /resource with reader role (denied)",
			input: auth.Input{
				Method: "POST",
				Path:   "/resource",
				Roles:  []string{"reader"},
			},
			expected: false,
		},
		{
			name: "GET /resource with admin role",
			input: auth.Input{
				Method: "GET",
				Path:   "/resource",
				Roles:  []string{"admin"},
			},
			expected: true,
		},
		{
			name: "DELETE /resource with admin role",
			input: auth.Input{
				Method: "DELETE",
				Path:   "/resource",
				Roles:  []string{"admin"},
			},
			expected: true,
		},
		{
			name: "GET /other with reader role (denied)",
			input: auth.Input{
				Method: "GET",
				Path:   "/other",
				Roles:  []string{"reader"},
			},
			expected: false,
		},
		{
			name: "GET /resource with no roles",
			input: auth.Input{
				Method: "GET",
				Path:   "/resource",
				Roles:  []string{},
			},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			allowed, err := authorizer.IsAllowed(ctx, tt.input)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if allowed != tt.expected {
				t.Errorf("expected %v, got %v", tt.expected, allowed)
			}
		})
	}
}
