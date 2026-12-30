// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Schildkrote/oiaf/core/internal/storage"
	"github.com/Schildkrote/oiaf/core/internal/types"
)

type Engine interface {
	Evaluate(ctx context.Context, req types.AccessRequest) (types.PolicyDecision, error)
}

type BuiltinEngine struct {
	store storage.Store
}

func NewBuiltinEngine(store storage.Store) *BuiltinEngine {
	return &BuiltinEngine{store: store}
}

// EvaluateInline evaluates a single policy supplied by the caller without
// reading from or writing to the policy store. Disabled and non-matching
// policies fall back to the same sensitivity-based default as Evaluate.
func (e *BuiltinEngine) EvaluateInline(ctx context.Context, p *types.Policy, req types.AccessRequest) (types.PolicyDecision, error) {
	if err := ValidatePolicy(p); err != nil {
		return types.PolicyDecision{}, err
	}
	if !p.Enabled {
		return defaultDecision(req), nil
	}

	reqMap, err := requestToMap(req)
	if err != nil {
		return types.PolicyDecision{}, fmt.Errorf("converting request to map: %w", err)
	}

	matched, err := evaluateConditions(p.Conditions, reqMap)
	if err != nil {
		return types.PolicyDecision{}, fmt.Errorf("evaluating policy conditions: %w", err)
	}
	if matched {
		return types.PolicyDecision{
			Effect:    p.Effect,
			PolicyID:  p.ID,
			Reasons:   []string{fmt.Sprintf("policy %s matched", p.ID)},
			Challenge: p.Challenge,
		}, nil
	}

	return defaultDecision(req), nil
}

func (e *BuiltinEngine) Evaluate(ctx context.Context, req types.AccessRequest) (types.PolicyDecision, error) {
	policies, err := e.store.Policies(ctx).List(ctx)
	if err != nil {
		return types.PolicyDecision{}, fmt.Errorf("listing policies: %w", err)
	}

	var enabled []*types.Policy
	for _, p := range policies {
		if p.Enabled {
			enabled = append(enabled, p)
		}
	}

	sort.Slice(enabled, func(i, j int) bool {
		return enabled[i].Priority > enabled[j].Priority
	})

	reqMap, err := requestToMap(req)
	if err != nil {
		return types.PolicyDecision{}, fmt.Errorf("converting request to map: %w", err)
	}

	var matched []types.PolicyDecision
	for _, p := range enabled {
		cond, err := evaluateConditions(p.Conditions, reqMap)
		if err != nil {
			continue
		}
		if cond {
			matched = append(matched, types.PolicyDecision{
				Effect:    p.Effect,
				PolicyID:  p.ID,
				Reasons:   []string{fmt.Sprintf("policy %s matched", p.ID)},
				Challenge: p.Challenge,
			})
		}
	}

	order := map[types.Decision]int{
		types.DecisionDeny:      0,
		types.DecisionChallenge: 1,
		types.DecisionAlert:     2,
		types.DecisionAllow:     3,
	}

	if len(matched) > 0 {
		sort.Slice(matched, func(i, j int) bool {
			return order[matched[i].Effect] < order[matched[j].Effect]
		})
		return matched[0], nil
	}

	return defaultDecision(req), nil
}

func defaultDecision(req types.AccessRequest) types.PolicyDecision {
	sens := strings.ToLower(req.Resource.Sensitivity)
	if sens == "high" || sens == "critical" {
		return types.PolicyDecision{
			Effect:  types.DecisionDeny,
			Reasons: []string{"default deny for high/critical sensitivity resource"},
		}
	}
	if sens == "low" {
		return types.PolicyDecision{
			Effect:  types.DecisionAllow,
			Reasons: []string{"default allow for low sensitivity resource"},
		}
	}

	return types.PolicyDecision{
		Effect:  types.DecisionDeny,
		Reasons: []string{"no policy matched"},
	}
}

// ValidatePolicy checks the policy contract accepted by the inline policy
// test endpoint. Stored policies are not validated by Evaluate so that
// existing fail-closed behaviour for legacy stored documents is preserved.
func ValidatePolicy(p *types.Policy) error {
	if p == nil {
		return fmt.Errorf("policy is required")
	}
	switch p.Effect {
	case types.DecisionAllow, types.DecisionDeny, types.DecisionChallenge, types.DecisionAlert:
	case "":
		return fmt.Errorf("policy effect is required")
	default:
		return fmt.Errorf("unsupported policy effect: %q", p.Effect)
	}
	if err := ValidateConditions(p.Conditions); err != nil {
		return fmt.Errorf("invalid policy conditions: %w", err)
	}
	if p.Challenge != nil {
		if err := validateChallengeSpec(p.Challenge); err != nil {
			return fmt.Errorf("invalid policy challenge: %w", err)
		}
	}
	return nil
}

// ValidateConditions validates a policy condition tree before evaluation.
func ValidateConditions(raw json.RawMessage) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return fmt.Errorf("conditions are required")
	}
	return validateConditionNode(raw)
}

func validateConditionNode(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("condition node must be a JSON object")
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil || fields == nil {
		return fmt.Errorf("condition node must be a JSON object")
	}
	if len(fields) == 0 {
		return fmt.Errorf("condition node must not be empty")
	}

	for key := range fields {
		switch key {
		case "all", "any", "not", "path", "op", "value":
		default:
			return fmt.Errorf("unknown condition field: %q", key)
		}
	}

	_, hasAll := fields["all"]
	_, hasAny := fields["any"]
	_, hasNot := fields["not"]
	_, hasPath := fields["path"]
	_, hasOp := fields["op"]
	_, hasValue := fields["value"]

	hasLeaf := hasPath || hasOp || hasValue
	forms := 0
	if hasAll {
		forms++
	}
	if hasAny {
		forms++
	}
	if hasNot {
		forms++
	}
	if hasLeaf {
		forms++
	}
	if forms != 1 {
		return fmt.Errorf("condition node must contain exactly one of all, any, not, or a leaf")
	}

	switch {
	case hasAll:
		if len(fields) != 1 {
			return fmt.Errorf("all cannot be combined with other condition fields")
		}
		return validateConditionList(fields["all"], "all")
	case hasAny:
		if len(fields) != 1 {
			return fmt.Errorf("any cannot be combined with other condition fields")
		}
		return validateConditionList(fields["any"], "any")
	case hasNot:
		if len(fields) != 1 {
			return fmt.Errorf("not cannot be combined with other condition fields")
		}
		return validateConditionNode(fields["not"])
	}

	if !hasPath {
		return fmt.Errorf("condition leaf path is required")
	}
	var path string
	if err := json.Unmarshal(fields["path"], &path); err != nil || path == "" {
		return fmt.Errorf("condition leaf path must be a non-empty string")
	}

	if !hasOp {
		return fmt.Errorf("condition leaf op is required")
	}
	var op string
	if err := json.Unmarshal(fields["op"], &op); err != nil || op == "" {
		return fmt.Errorf("condition leaf op must be a non-empty string")
	}
	if !isSupportedOperator(op) {
		return fmt.Errorf("unknown operator: %s", op)
	}
	if op != "exists" && op != "not_exists" && !hasValue {
		return fmt.Errorf("condition operator %q requires a value", op)
	}
	return nil
}

func validateConditionList(raw json.RawMessage, name string) error {
	var children []json.RawMessage
	if err := json.Unmarshal(raw, &children); err != nil || children == nil {
		return fmt.Errorf("%s must be a non-empty array of conditions", name)
	}
	if len(children) == 0 {
		return fmt.Errorf("%s must contain at least one condition", name)
	}
	for _, child := range children {
		if err := validateConditionNode(child); err != nil {
			return err
		}
	}
	return nil
}

func isSupportedOperator(op string) bool {
	switch op {
	case "exists", "not_exists", "eq", "neq", "in", "not_in",
		"contains", "not_contains", "gt", "gte", "lt", "lte", "regex":
		return true
	default:
		return false
	}
}

func validateChallengeSpec(c *types.ChallengeSpec) error {
	if len(c.Methods) == 0 {
		return fmt.Errorf("challenge.methods must contain at least one method")
	}
	for _, method := range c.Methods {
		switch method {
		case types.MFAMethodTOTP, types.MFAMethodPush, types.MFAMethodWebAuthn, types.MFAMethodEmail, types.MFAMethodSMS:
		default:
			return fmt.Errorf("unsupported challenge method: %q", method)
		}
	}
	return nil
}

// ValidateAccessRequest checks the request input accepted by the inline
// policy test endpoint.
func ValidateAccessRequest(req *types.AccessRequest) error {
	if req == nil {
		return fmt.Errorf("request is required")
	}
	if req.Identity.Username == "" {
		return fmt.Errorf("identity.username is required")
	}
	if req.Resource.Type == "" && req.Resource.Name == "" && req.Resource.Sensitivity == "" {
		return fmt.Errorf("resource is required")
	}
	if req.Resource.Sensitivity != "" {
		switch strings.ToLower(req.Resource.Sensitivity) {
		case "low", "medium", "high", "critical":
		default:
			return fmt.Errorf("invalid resource sensitivity: %q", req.Resource.Sensitivity)
		}
	}
	return nil
}

func requestToMap(req types.AccessRequest) (map[string]interface{}, error) {
	data, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	var m map[string]interface{}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func resolvePath(m map[string]interface{}, path string) (interface{}, bool) {
	parts := strings.Split(path, ".")
	var current interface{} = m
	for _, part := range parts {
		switch v := current.(type) {
		case map[string]interface{}:
			val, ok := v[part]
			if !ok {
				return nil, false
			}
			current = val
		default:
			return nil, false
		}
	}
	return current, true
}

type conditionNode struct {
	All   []json.RawMessage `json:"all"`
	Any   []json.RawMessage `json:"any"`
	Not   *json.RawMessage  `json:"not"`
	Path  string            `json:"path"`
	Op    string            `json:"op"`
	Value interface{}       `json:"value"`
}

func evaluateConditions(raw json.RawMessage, reqMap map[string]interface{}) (bool, error) {
	var node conditionNode
	if err := json.Unmarshal(raw, &node); err != nil {
		return false, err
	}

	if node.All != nil {
		for _, sub := range node.All {
			result, err := evaluateConditions(sub, reqMap)
			if err != nil {
				return false, err
			}
			if !result {
				return false, nil
			}
		}
		return true, nil
	}

	if node.Any != nil {
		for _, sub := range node.Any {
			result, err := evaluateConditions(sub, reqMap)
			if err != nil {
				return false, err
			}
			if result {
				return true, nil
			}
		}
		return false, nil
	}

	if node.Not != nil {
		result, err := evaluateConditions(*node.Not, reqMap)
		if err != nil {
			return false, err
		}
		return !result, nil
	}

	if node.Path != "" && node.Op != "" {
		return evaluateLeaf(node.Path, node.Op, node.Value, reqMap)
	}

	return false, nil
}

func evaluateLeaf(path, op string, value interface{}, reqMap map[string]interface{}) (bool, error) {
	actual, exists := resolvePath(reqMap, path)

	switch op {
	case "exists":
		return exists, nil
	case "not_exists":
		return !exists, nil
	}

	if !exists {
		return false, nil
	}

	switch op {
	case "eq":
		return compareEq(actual, value), nil
	case "neq":
		return !compareEq(actual, value), nil
	case "in":
		return compareIn(actual, value), nil
	case "not_in":
		return !compareIn(actual, value), nil
	case "contains":
		return compareContains(actual, value), nil
	case "not_contains":
		return !compareContains(actual, value), nil
	case "gt":
		return compareNumeric(actual, value, func(a, b float64) bool { return a > b }), nil
	case "gte":
		return compareNumeric(actual, value, func(a, b float64) bool { return a >= b }), nil
	case "lt":
		return compareNumeric(actual, value, func(a, b float64) bool { return a < b }), nil
	case "lte":
		return compareNumeric(actual, value, func(a, b float64) bool { return a <= b }), nil
	case "regex":
		return compareRegex(actual, value), nil
	default:
		return false, fmt.Errorf("unknown operator: %s", op)
	}
}

func compareEq(actual, expected interface{}) bool {
	return fmt.Sprintf("%v", actual) == fmt.Sprintf("%v", expected)
}

func compareIn(actual, expected interface{}) bool {
	switch v := expected.(type) {
	case []interface{}:
		actualStr := fmt.Sprintf("%v", actual)
		for _, item := range v {
			if fmt.Sprintf("%v", item) == actualStr {
				return true
			}
		}
	}
	return false
}

func compareContains(actual, expected interface{}) bool {
	switch v := actual.(type) {
	case []interface{}:
		expectedStr := fmt.Sprintf("%v", expected)
		for _, item := range v {
			if fmt.Sprintf("%v", item) == expectedStr {
				return true
			}
		}
	case string:
		return strings.Contains(v, fmt.Sprintf("%v", expected))
	}
	return false
}

func compareNumeric(actual, expected interface{}, cmp func(float64, float64) bool) bool {
	a, ok1 := toFloat64(actual)
	b, ok2 := toFloat64(expected)
	if !ok1 || !ok2 {
		return false
	}
	return cmp(a, b)
}

func toFloat64(v interface{}) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

func compareRegex(actual, expected interface{}) bool {
	pattern, ok := expected.(string)
	if !ok {
		return false
	}
	actualStr := fmt.Sprintf("%v", actual)
	re, err := regexp.Compile(pattern)
	if err != nil {
		return false
	}
	return re.MatchString(actualStr)
}
