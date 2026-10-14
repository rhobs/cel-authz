package authz

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
	if request == nil {
		return ResolvedInputs{}, errors.New("check request is nil")
	}
	attributes := request.GetAttributes()

	tenant, err := resolveStringSource(api.TenantSourceName, config.DataSources.TenantSource, attributes)
	if err != nil {
		return ResolvedInputs{}, err
	}
	roleKey, err := resolveRequestedRole(config, attributes)
	if err != nil {
		return ResolvedInputs{}, err
	}
	claims, err := resolveClaims(config.DataSources.JWTPayloadSource, attributes)
	if err != nil {
		return ResolvedInputs{}, err
	}
	subjectKeys, err := resolveSubjects(config.RoleMappings, claims)
	if err != nil {
		return ResolvedInputs{}, err
	}

	return ResolvedInputs{Tenant: tenant, RoleKey: roleKey, SubjectKeys: subjectKeys}, nil
}

func resolveRequestedRole(config api.API, attributes *authv3.AttributeContext) (string, error) {
	resourceValue, resourceIndex, err := selectConfiguredSource(api.ResourceSourceName, config.DataSources.ResourceSource, attributes)
	if err != nil {
		return "", err
	}
	actionValue, actionIndex, err := selectConfiguredSource(api.ActionSourceName, config.DataSources.ActionSource, attributes)
	if err != nil {
		return "", err
	}
	if resourceValue != nil || actionValue != nil {
		if resourceValue == nil || actionValue == nil {
			return "", errors.New("resource and action must both be provided for a direct check")
		}
		methodValue, _, err := selectConfiguredSource(api.MethodSourceName, config.DataSources.MethodSource, attributes)
		if err != nil {
			return "", err
		}
		pathValue, _, err := selectConfiguredSource(api.PathSourceName, config.DataSources.PathSource, attributes)
		if err != nil {
			return "", err
		}
		if methodValue != nil || pathValue != nil {
			return "", errors.New("resource/action and method/path inputs are mutually exclusive")
		}
		resource, err := stringSourceValue(api.ResourceSourceName, resourceValue, resourceIndex)
		if err != nil {
			return "", err
		}
		action, err := stringSourceValue(api.ActionSourceName, actionValue, actionIndex)
		if err != nil {
			return "", err
		}
		return resolveResourceActionRole(config.Resources, resource, action)
	}
	if config.DataSources.MethodSource == nil || config.DataSources.PathSource == nil {
		return "", errors.New("resource and action must both be provided for a direct check")
	}
	method, err := resolveStringSource(api.MethodSourceName, *config.DataSources.MethodSource, attributes)
	if err != nil {
		return "", err
	}
	path, err := resolveStringSource(api.PathSourceName, *config.DataSources.PathSource, attributes)
	if err != nil {
		return "", err
	}
	return resolveRole(config.Resources, method, path)
}

func resolveResourceActionRole(resources []api.Resource, resourceName, action string) (string, error) {
	for _, resource := range resources {
		if resource.Name != resourceName {
			continue
		}
		role, exists := resource.Roles[action]
		if !exists {
			return "", fmt.Errorf("%s: unknown action %q for resource %q", api.ActionSourceName, action, resourceName)
		}
		return casbin.RoleKey(role.Name), nil
	}
	return "", fmt.Errorf("%s: unknown resource %q", api.ResourceSourceName, resourceName)
}

func resolveStringSource(name string, sources api.SourceList, attributes *authv3.AttributeContext) (string, error) {
	value, index, err := selectSource(name, sources, attributes)
	if err != nil {
		return "", err
	}
	return stringSourceValue(name, value, index)
}

func stringSourceValue(name string, value *structpb.Value, index int) (string, error) {
	text, ok := value.GetKind().(*structpb.Value_StringValue)
	if !ok {
		return "", fmt.Errorf("%s.any_of[%d]: value must be a string", name, index)
	}
	if strings.TrimSpace(text.StringValue) != text.StringValue {
		return "", fmt.Errorf("%s.any_of[%d]: value must not have surrounding whitespace", name, index)
	}
	return text.StringValue, nil
}

func resolveClaims(sources api.SourceList, attributes *authv3.AttributeContext) (map[string]any, error) {
	const name = api.JWTPayloadSourceName
	value, index, err := selectSource(name, sources, attributes)
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	switch payload := value.GetKind().(type) {
	case *structpb.Value_StringValue:
		if err := json.Unmarshal([]byte(payload.StringValue), &claims); err != nil {
			return nil, fmt.Errorf("%s.any_of[%d]: payload must be a JSON object", name, index)
		}
	case *structpb.Value_StructValue:
		claims = payload.StructValue.AsMap()
	default:
		return nil, fmt.Errorf("%s.any_of[%d]: payload must be an object or JSON object string", name, index)
	}
	if len(claims) == 0 {
		return nil, fmt.Errorf("%s.any_of[%d]: payload must be a non-empty object", name, index)
	}
	return claims, nil
}

func selectSource(name string, sources api.SourceList, attributes *authv3.AttributeContext) (*structpb.Value, int, error) {
	value, index, err := selectOptionalSource(name, sources, attributes)
	if err != nil {
		return nil, -1, err
	}
	if value == nil {
		return nil, -1, fmt.Errorf("%s: no non-empty source", name)
	}
	return value, index, nil
}

func selectConfiguredSource(name string, sources *api.SourceList, attributes *authv3.AttributeContext) (*structpb.Value, int, error) {
	if sources == nil {
		return nil, -1, nil
	}
	return selectOptionalSource(name, *sources, attributes)
}

func selectOptionalSource(name string, sources api.SourceList, attributes *authv3.AttributeContext) (*structpb.Value, int, error) {
	for index, source := range sources.AnyOf {
		value, err := valueFromSource(source, attributes)
		if err != nil {
			return nil, -1, fmt.Errorf("%s.any_of[%d]: %w", name, index, err)
		}
		if !emptySourceValue(value) {
			return value, index, nil
		}
	}
	return nil, -1, nil
}

func valueFromSource(source api.DataSource, attributes *authv3.AttributeContext) (*structpb.Value, error) {
	switch selected := source.(type) {
	case api.ContextExtensionSource:
		return structpb.NewStringValue(attributes.GetContextExtensions()[selected.Key]), nil
	case *api.ContextExtensionSource:
		if selected == nil {
			return nil, errors.New("nil context extension source")
		}
		return valueFromSource(*selected, attributes)
	case api.RequestAttributeSource:
		var value string
		httpRequest := attributes.GetRequest().GetHttp()
		switch selected.Attribute {
		case "request.http.method":
			value = httpRequest.GetMethod()
		case "request.http.path":
			value = httpRequest.GetPath()
		case "request.url_path":
			value = urlPath(httpRequest.GetPath())
		default:
			return nil, fmt.Errorf("unsupported request attribute %q", selected.Attribute)
		}
		return structpb.NewStringValue(value), nil
	case *api.RequestAttributeSource:
		if selected == nil {
			return nil, errors.New("nil request attribute source")
		}
		return valueFromSource(*selected, attributes)
	case api.DynamicMetadataSource:
		metadata := attributes.GetMetadataContext().GetFilterMetadata()[selected.Namespace]
		return metadata.GetFields()[selected.Key], nil
	case *api.DynamicMetadataSource:
		if selected == nil {
			return nil, errors.New("nil dynamic metadata source")
		}
		return valueFromSource(*selected, attributes)
	default:
		return nil, fmt.Errorf("unsupported data source %T", source)
	}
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

func resolveRole(resources []api.Resource, method, path string) (string, error) {
	path = urlPath(path)
	if !strings.HasPrefix(path, "/") {
		return "", errors.New(api.PathSourceName + ": path must start with /")
	}

	var requiredRole string
	for _, resource := range resources {
		for _, role := range resource.Roles {
			for _, rule := range role.Paths {
				if !slices.Contains(rule.Methods, method) || !pathMatches(rule.Path, path) {
					continue
				}
				if requiredRole != "" && requiredRole != role.Name {
					return "", errors.New("multiple roles match method and path")
				}
				requiredRole = role.Name
			}
		}
	}
	if requiredRole == "" {
		return "", errors.New("no role matches method and path")
	}
	return casbin.RoleKey(requiredRole), nil
}

func urlPath(path string) string {
	path, _, _ = strings.Cut(path, "?")
	return path
}

func pathMatches(pattern, path string) bool {
	patternSegments := strings.Split(pattern, "/")
	pathSegments := strings.Split(path, "/")
	if len(patternSegments) != len(pathSegments) {
		return false
	}
	for index, segment := range patternSegments {
		if segment == pathSegments[index] {
			continue
		}
		if !placeholder(segment) || pathSegments[index] == "" {
			return false
		}
	}
	return true
}

func placeholder(segment string) bool {
	return len(segment) > 2 && segment[0] == '{' && segment[len(segment)-1] == '}' &&
		!strings.ContainsAny(segment[1:len(segment)-1], "{}")
}

func resolveSubjects(mappings []api.RoleMapping, claims map[string]any) ([]string, error) {
	issuer, ok := claims["iss"].(string)
	if !ok || issuer == "" {
		return nil, errors.New(api.JWTPayloadSourceName + ": iss claim must be a non-empty string")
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
		return nil, errors.New(api.JWTPayloadSourceName + ": no role mapping matches iss claim")
	}
	if len(subjectKeys) == 0 {
		return nil, errors.New(api.JWTPayloadSourceName + ": no usable subjects")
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
