package auth

import (
	"context"
	"fmt"
	"os"

	"github.com/open-policy-agent/opa/rego"
)

// Input представляет структуру, отправляемую в OPA для оценки
type Input struct {
	Method string   `json:"method"`
	Path   string   `json:"path"`
	Roles  []string `json:"roles"`
}

// Authorizer управляет оценкой политики OPA
type Authorizer struct {
	query rego.PreparedEvalQuery
}

// NewAuthorizer инициализирует движок OPA с указанным файлом политики
func NewAuthorizer(ctx context.Context, policyPath string) (*Authorizer, error) {
	// Читаем файл политики
	policyContent, err := os.ReadFile(policyPath)
	if err != nil {
		return nil, fmt.Errorf("не удалось прочитать файл политики: %w", err)
	}

	// Подготавливаем запрос
	query, err := rego.New(
		rego.Query("data.auth.allow"),
		rego.Module("auth.rego", string(policyContent)),
	).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("не удалось подготовить запрос OPA: %w", err)
	}

	return &Authorizer{query: query}, nil
}

// IsAllowed оценивает политику относительно предоставленных входных данных
func (a *Authorizer) IsAllowed(ctx context.Context, input Input) (bool, error) {
	results, err := a.query.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return false, fmt.Errorf("ошибка оценки OPA: %w", err)
	}

	if len(results) == 0 {
		return false, nil
	}

	// Результат должен быть логическим значением (boolean)
	allowed, ok := results[0].Expressions[0].Value.(bool)
	if !ok {
		return false, fmt.Errorf("неожиданный тип результата от OPA: %T", results[0].Expressions[0].Value)
	}

	return allowed, nil
}

// ReloadAuthorizer переподготавливает запрос (для горячей перезагрузки)
func (a *Authorizer) ReloadAuthorizer(ctx context.Context, policyPath string) error {
	newAuth, err := NewAuthorizer(ctx, policyPath)
	if err != nil {
		return err
	}
	a.query = newAuth.query
	return nil
}
