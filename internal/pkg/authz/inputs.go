package authz

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/protobuf/types/known/structpb"

	"rhobs-authz-new/internal/pkg/casbin"
	"rhobs-authz-new/pkg/api"
)

// ResolvedInputs holds the tenant, required role, and resolved subjects.
type ResolvedInputs struct {
	Tenant      string
	RoleKey     string
	SubjectKeys []string
}

// ResolveInputs maps a CheckRequest and a validated API config to ResolvedInputs.
func ResolveInputs(config api.API, request *authv3.CheckRequest) (ResolvedInputs, error) {
	inputs, _, err := resolveInputsForCheck(config, request)
	if err != nil {
		return ResolvedInputs{}, err
	}
	return inputs, nil
}

func resolveInputsForCheck(config api.API, request *authv3.CheckRequest) (inputs ResolvedInputs, issuer string, err error) {
	if request == nil {
		return inputs, "", errors.New("check request is nil")
	}
	attributes := request.GetAttributes()

	metadata, err := resolveAttributeObject(config.DataSources.Attributes, attributes)
	if err != nil {
		return inputs, "", err
	}
	inputs.Tenant, err = resolveAttributeString("tenant", config.DataSources.Attributes.Tenant, metadata)
	if err != nil {
		return inputs, "", err
	}
	role, err := resolveAttributeString("role", config.DataSources.Attributes.Role, metadata)
	if err != nil {
		return inputs, "", err
	}
	inputs.RoleKey = casbin.RoleKey(role)
	claims, err := resolveClaims(config.DataSources.JWT, attributes)
	if err != nil {
		return inputs, "", err
	}
	issuer, _ = claims["iss"].(string)
	inputs.SubjectKeys, err = resolveSubjects(config.RoleMappings, claims)
	return inputs, issuer, err
}

func resolveAttributeObject(source api.AttributesSource, attributes *authv3.AttributeContext) (*structpb.Struct, error) {
	value := valueFromMetadata(source.Namespace, source.Key, attributes)
	if emptySourceValue(value) {
		return nil, errors.New(api.AttributesSourceName + ": no non-empty source")
	}
	object, ok := value.GetKind().(*structpb.Value_StructValue)
	if !ok || object.StructValue == nil {
		return nil, errors.New(api.AttributesSourceName + ": value must be an object")
	}
	return object.StructValue, nil
}

func resolveAttributeString(name, key string, attributes *structpb.Struct) (string, error) {
	value := attributes.GetFields()[key]
	if emptySourceValue(value) {
		return "", fmt.Errorf("%s.%s: value is required", api.AttributesSourceName, name)
	}
	text, ok := value.GetKind().(*structpb.Value_StringValue)
	if !ok {
		return "", fmt.Errorf("%s.%s: value must be a string", api.AttributesSourceName, name)
	}
	if strings.TrimSpace(text.StringValue) != text.StringValue {
		return "", fmt.Errorf("%s.%s: value must not have surrounding whitespace", api.AttributesSourceName, name)
	}
	return text.StringValue, nil
}

func resolveClaims(source api.DynamicMetadataSource, attributes *authv3.AttributeContext) (map[string]any, error) {
	const name = api.JWTSourceName
	value := valueFromMetadata(source.Namespace, source.Key, attributes)
	if emptySourceValue(value) {
		return nil, errors.New(name + ": no non-empty source")
	}
	var claims map[string]any
	switch payload := value.GetKind().(type) {
	case *structpb.Value_StringValue:
		if err := json.Unmarshal([]byte(payload.StringValue), &claims); err != nil {
			return nil, fmt.Errorf("%s: payload must be a JSON object", name)
		}
	case *structpb.Value_StructValue:
		claims = payload.StructValue.AsMap()
	default:
		return nil, fmt.Errorf("%s: payload must be an object or JSON object string", name)
	}
	if len(claims) == 0 {
		return nil, fmt.Errorf("%s: payload must be a non-empty object", name)
	}
	return claims, nil
}

func valueFromMetadata(namespace, key string, attributes *authv3.AttributeContext) *structpb.Value {
	return attributes.GetMetadataContext().GetFilterMetadata()[namespace].GetFields()[key]
}

func emptySourceValue(value *structpb.Value) bool {
	switch selected := value.GetKind().(type) {
	case nil, *structpb.Value_NullValue:
		return true
	case *structpb.Value_StringValue:
		return selected.StringValue == ""
	case *structpb.Value_StructValue:
		return selected.StructValue == nil || len(selected.StructValue.Fields) == 0
	case *structpb.Value_ListValue:
		return selected.ListValue == nil || len(selected.ListValue.Values) == 0
	default:
		return false
	}
}

func resolveSubjects(mappings []api.RoleMapping, claims map[string]any) ([]string, error) {
	issuer, ok := claims["iss"].(string)
	if !ok || issuer == "" {
		return nil, errors.New(api.JWTSourceName + ": iss claim must be a non-empty string")
	}

	var subjectKeys []string
	seen := make(map[string]struct{})
	matchedIssuer := false
	for _, mapping := range mappings {
		if mapping.Type != "jwt" || mapping.Issuer != issuer {
			continue
		}
		matchedIssuer = true
		for _, subject := range mapping.Subjects {
			if !conditionMatches(subject.When, claims) {
				continue
			}
			value, found := claimValue(subject.Claim, claims)
			if !found {
				continue
			}
			if subject.Many {
				values, ok := value.([]any)
				if !ok {
					continue
				}
				for _, item := range values {
					subjectKeys = appendSubjectKey(subjectKeys, seen, subject, item)
				}
				continue
			}
			subjectKeys = appendSubjectKey(subjectKeys, seen, subject, value)
		}
	}
	if !matchedIssuer {
		return nil, errors.New(api.JWTSourceName + ": no role mapping matches iss claim")
	}
	if len(subjectKeys) == 0 {
		return nil, errors.New(api.JWTSourceName + ": no usable subjects")
	}
	return subjectKeys, nil
}

func conditionMatches(condition *api.ClaimCondition, claims map[string]any) bool {
	if condition == nil {
		return true
	}
	value, found := claimValue(condition.Claim, claims)
	actual, ok := value.(bool)
	return found && ok && actual == condition.Equals
}

func claimValue(path *api.ClaimPath, claims map[string]any) (any, bool) {
	if path == nil {
		return nil, false
	}
	var value any = claims
	for _, key := range *path {
		object, ok := value.(map[string]any)
		if !ok {
			return nil, false
		}
		value, ok = object[key]
		if !ok {
			return nil, false
		}
	}
	return value, true
}

func appendSubjectKey(keys []string, seen map[string]struct{}, mapping api.SubjectMapping, value any) []string {
	id, ok := value.(string)
	if !ok {
		return keys
	}
	subject := api.SubjectRef{Kind: mapping.Kind, Namespace: mapping.Namespace, ID: id}
	if err := subject.Valid(); err != nil {
		return keys
	}
	key := casbin.SubjectKey(subject)
	if _, exists := seen[key]; exists {
		return keys
	}
	seen[key] = struct{}{}
	return append(keys, key)
}
