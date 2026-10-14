package casbin

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"

	casbinv2 "github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/model"
	"github.com/casbin/casbin/v2/persist"
)

var errReadOnlyPolicy = errors.New("compiled Casbin policy is read-only")

// NewEnforcer loads a compiled model and policy into an in-memory enforcer.
func NewEnforcer(modelConf, policyCSV []byte) (*casbinv2.Enforcer, error) {
	loadedModel, err := model.NewModelFromString(string(modelConf))
	if err != nil {
		return nil, fmt.Errorf("parse Casbin model: %w", err)
	}

	enforcer, err := casbinv2.NewEnforcer(loadedModel, compiledPolicyAdapter{policyCSV: policyCSV})
	if err != nil {
		return nil, fmt.Errorf("load Casbin policy: %w", err)
	}
	enforcer.EnableAutoSave(false)
	return enforcer, nil
}

type compiledPolicyAdapter struct {
	policyCSV []byte
}

func (a compiledPolicyAdapter) LoadPolicy(loadedModel model.Model) error {
	reader := csv.NewReader(bytes.NewReader(a.policyCSV))
	reader.FieldsPerRecord = -1
	for row := 1; ; row++ {
		rule, err := reader.Read()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("parse policy row %d: %w", row, err)
		}
		if len(rule) < 2 || rule[0] == "" {
			return fmt.Errorf("policy row %d must have a rule type and value", row)
		}
		if err := persist.LoadPolicyArray(rule, loadedModel); err != nil {
			return fmt.Errorf("load policy row %d: %w", row, err)
		}
	}
}

func (compiledPolicyAdapter) SavePolicy(model.Model) error {
	return errReadOnlyPolicy
}

func (compiledPolicyAdapter) AddPolicy(string, string, []string) error {
	return errReadOnlyPolicy
}

func (compiledPolicyAdapter) RemovePolicy(string, string, []string) error {
	return errReadOnlyPolicy
}

func (compiledPolicyAdapter) RemoveFilteredPolicy(string, string, int, ...string) error {
	return errReadOnlyPolicy
}
