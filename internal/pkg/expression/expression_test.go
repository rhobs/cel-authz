package expression

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestCompile(t *testing.T) {
	for _, source := range []string{"", "jwt.", "42", `"true"`, "attributes.flag", "query == ''", "selector.name == ''", "request.method == 'GET'", "token.iss == ''", "provider.iss == ''"} {
		t.Run(source, func(t *testing.T) {
			if _, err := compilePredicate(source); err == nil {
				t.Fatal("accepted invalid predicate")
			}
		})
	}
	program, err := compilePredicate(`jwt.iss == "internal" && attributes.environment != "all" && envoy.request.method == "GET"`)
	if err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{"jwt", "attributes", "envoy"} {
		if !program.Uses(root) {
			t.Errorf("missing input reference %s", root)
		}
	}
	program, err = compilePredicate(`attributes.name == "jwt"`)
	if err != nil || program.Uses("jwt") {
		t.Fatalf("string mistaken for input reference: %v", err)
	}
}

func TestNestedInputsAndReuse(t *testing.T) {
	program, err := compilePredicate(`has(jwt.iss) && jwt.iss == "internal" && has(jwt.realm_access) && has(jwt.realm_access.roles) && "reader" in jwt.realm_access.roles && attributes.organization.id == "platform" && attributes["service.name"] == "metrics" && jwt["https://example.com/roles"][0] == "reader" && envoy.request.method == "GET"`)
	if err != nil {
		t.Fatal(err)
	}
	inputs := Inputs{
		JWT:        map[string]any{"iss": "internal", "realm_access": map[string]any{"roles": []any{"reader"}}, "https://example.com/roles": []any{"reader"}},
		Attributes: map[string]any{"organization": map[string]any{"id": "platform"}, "service.name": "metrics"},
		Envoy:      map[string]any{"request": map[string]any{"method": "GET"}},
	}
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			if got, err := evalPredicate(program, t.Context(), inputs); err != nil || !got {
				t.Errorf("Eval = %t, %v", got, err)
			}
		})
	}
	workers.Wait()
	for _, jwt := range []map[string]any{nil, {}, {"iss": "partner"}, {"iss": "internal"}, {"iss": "internal", "realm_access": map[string]any{}}} {
		other := inputs
		other.JWT = jwt
		if got, err := evalPredicate(program, t.Context(), other); err != nil || got {
			t.Errorf("guarded nonmatch = %t, %v", got, err)
		}
	}
}

func TestEvaluationErrors(t *testing.T) {
	for _, source := range []string{`attributes.missing != "all"`, `attributes.number.startsWith("x")`, `attributes.flag && true`, `envoy.connection.requested_server_name == "example.com"`} {
		program, err := compilePredicate(source)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := evalPredicate(program, t.Context(), Inputs{Attributes: map[string]any{"number": 42, "flag": "true"}}); err == nil {
			t.Errorf("accepted invalid input for %s", source)
		}
	}
}

func TestCostLimit(t *testing.T) {
	program, err := compilePredicate(`attributes.items.all(x, x >= 0)`)
	if err != nil {
		t.Fatal(err)
	}
	items := make([]int, CostLimit)
	if _, err := evalPredicate(program, t.Context(), Inputs{Attributes: map[string]any{"items": items}}); err == nil || !errors.Is(err, ErrCostLimit) {
		t.Fatalf("cost exhaustion = %v", err)
	}
	if got, err := evalPredicate(program, t.Context(), Inputs{Attributes: map[string]any{"items": []int{1, 2}}}); err != nil || !got {
		t.Fatalf("reuse after exhaustion = %t, %v", got, err)
	}
}

func compilePredicate(source string) (*Program, error) {
	compiler, err := NewCompiler()
	if err != nil {
		return nil, err
	}
	return compiler.Compile(source)
}
func evalPredicate(p *Program, ctx context.Context, inputs Inputs) (bool, error) {
	result, _, err := p.Eval(ctx, inputs)
	return result, err
}
func TestCancellationAndSanitizedErrors(t *testing.T) {
	program, err := compilePredicate(`attributes.value.startsWith("prefix")`)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := program.Eval(ctx, Inputs{}); !errors.Is(err, ErrEvaluation) {
		t.Fatal("accepted canceled evaluation")
	}
	_, _, err = program.Eval(t.Context(), Inputs{Attributes: map[string]any{"value": []string{"private-value"}}})
	if err == nil || strings.Contains(err.Error(), "private-value") {
		t.Fatal("evaluation error was not sanitized")
	}
}

func TestCompileLimits(t *testing.T) {
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{
		`"` + strings.Repeat("x", 8193) + `" == ""`,
		`attributes.items.all(a, attributes.items.all(b, attributes.items.all(c, attributes.items.all(d, d == 1))))`,
		strings.Repeat("(", 100) + "true" + strings.Repeat(")", 100),
	} {
		if _, err := compiler.Compile(source); err == nil {
			t.Fatal("accepted expression beyond compilation limits")
		}
	}
}
