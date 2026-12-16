// Package expression compiles bounded CEL programs over trusted request inputs.
package expression

import (
	"context"
	"errors"
	"fmt"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/interpreter"
)

const (
	CostLimit        uint64 = 10000
	RequestCostLimit uint64 = 100000
)

var (
	ErrEvaluation  = errors.New("CEL evaluation failed")
	ErrCostLimit   = fmt.Errorf("%w: cost limit exceeded", ErrEvaluation)
	ErrMemoryLimit = fmt.Errorf("%w: memory limit exceeded", ErrEvaluation)
)

type Inputs struct{ JWT, Attributes, Envoy map[string]any }
type Compiler struct{ env *cel.Env }
type Program struct {
	program cel.Program
	roots   map[string]bool
}

func NewCompiler() (*Compiler, error) {
	env, err := cel.NewEnv(
		cel.Variable("jwt", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("attributes", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("envoy", cel.MapType(cel.StringType, cel.DynType)),
		cel.ParserExpressionSizeLimit(8192), cel.ParserRecursionLimit(64),
		cel.ASTValidators(cel.ValidateComprehensionNestingLimit(3)),
	)
	if err != nil {
		return nil, err
	}
	return &Compiler{env: env}, nil
}

func (c *Compiler) Compile(source string) (*Program, error) {
	checked, issues := c.env.Compile(source)
	if err := issues.Err(); err != nil {
		return nil, err
	}
	kind := checked.OutputType().Kind()
	if kind != cel.BoolKind {
		return nil, errors.New("policy expression must return a Boolean")
	}
	program, err := c.env.Program(checked, cel.CostLimit(CostLimit), cel.MemoryLimit(1<<20), cel.InterruptCheckFrequency(100))
	if err != nil {
		return nil, err
	}
	roots := make(map[string]bool)
	for _, reference := range checked.NativeRep().ReferenceMap() {
		roots[reference.Name] = true
	}
	return &Program{program: program, roots: roots}, nil
}

func (p *Program) Uses(root string) bool { return p.roots[root] }

// Eval returns sanitized errors; CEL errors can contain request values.
func (p *Program) Eval(ctx context.Context, inputs Inputs) (bool, uint64, error) {
	if ctx.Err() != nil {
		return false, 0, ErrEvaluation
	}
	object := func(value map[string]any) map[string]any {
		if value == nil {
			return map[string]any{}
		}
		return value
	}
	result, details, err := p.program.ContextEval(ctx, map[string]any{
		"jwt": object(inputs.JWT), "attributes": object(inputs.Attributes), "envoy": object(inputs.Envoy),
	})
	var cost uint64
	if details != nil && details.ActualCost() != nil {
		cost = *details.ActualCost()
	}
	var canceled interpreter.EvalCancelledError
	if errors.As(err, &canceled) {
		switch canceled.Cause {
		case interpreter.CostLimitExceeded:
			return false, cost, ErrCostLimit
		case interpreter.MemoryLimitExceeded:
			return false, cost, ErrMemoryLimit
		}
	}
	if err != nil || types.IsUnknown(result) || types.IsError(result) {
		return false, cost, ErrEvaluation
	}
	value, ok := result.Value().(bool)
	if !ok {
		return false, cost, ErrEvaluation
	}
	return value, cost, nil
}

// FailureReason classifies failures without exporting CEL error text.
func FailureReason(err error) string {
	switch {
	case errors.Is(err, ErrCostLimit):
		return "cost_exhausted"
	case errors.Is(err, ErrMemoryLimit):
		return "memory_exhausted"
	default:
		return "evaluation_error"
	}
}
