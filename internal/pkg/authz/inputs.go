package authz

import (
	"errors"
	"strings"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/protobuf/types/known/structpb"

	"cel-authz/internal/pkg/expression"
	"cel-authz/pkg/api"
)

var (
	ErrInvalidRequest  = errors.New("invalid authorization request")
	ErrInvalidMetadata = errors.New("invalid authorization metadata")
	ErrInvalidTenant   = errors.New("invalid_tenant")
	ErrInvalidRole     = errors.New("invalid_role")
	ErrUnknownTenant   = errors.New("unknown_tenant")
	ErrUnknownRole     = errors.New("unknown_role")
)

type ResolvedInputs struct {
	expression.Inputs
	Tenant, Role string
}

// ResolveInputs preserves metadata types and exposes selected native properties.
func ResolveInputs(sources api.DataSources, request *authv3.CheckRequest) (ResolvedInputs, error) {
	inputs := ResolvedInputs{Inputs: expression.Inputs{JWT: map[string]any{}, Attributes: map[string]any{}, Envoy: map[string]any{}}}
	if request == nil || request.GetAttributes() == nil {
		return inputs, ErrInvalidRequest
	}
	attributes := request.GetAttributes()
	metadata := attributes.GetMetadataContext().GetFilterMetadata()
	if source := sources.Attributes; source != nil {
		value := metadata[source.Namespace].GetFields()[source.Key]
		if value != nil {
			object, ok := value.GetKind().(*structpb.Value_StructValue)
			if !ok || object.StructValue == nil {
				return inputs, ErrInvalidMetadata
			}
			inputs.Attributes = object.StructValue.AsMap()
		}
	}
	source := sources.Attributes
	if source == nil {
		return inputs, ErrInvalidMetadata
	}
	tenant, ok := inputs.Attributes[source.Tenant].(string)
	if !ok || api.ValidName(tenant) != nil {
		return inputs, ErrInvalidTenant
	}
	inputs.Tenant = tenant
	role, ok := inputs.Attributes[source.Role].(string)
	if !ok || api.ValidName(role) != nil {
		return inputs, ErrInvalidRole
	}
	inputs.Role = role
	if source := sources.JWT; source != nil {
		namespace := metadata[source.Namespace]
		if len(namespace.GetFields()) > 1 {
			return inputs, ErrInvalidMetadata
		}
		for _, value := range namespace.GetFields() {
			object, ok := value.GetKind().(*structpb.Value_StructValue)
			if !ok || object.StructValue == nil {
				return inputs, ErrInvalidMetadata
			}
			inputs.JWT = object.StructValue.AsMap()
		}
	}
	if http := attributes.GetRequest().GetHttp(); http != nil {
		properties := map[string]any{}
		for name, value := range map[string]string{
			"method": http.GetMethod(), "host": http.GetHost(), "scheme": http.GetScheme(), "protocol": http.GetProtocol(),
		} {
			if value != "" {
				properties[name] = value
			}
		}
		if path := http.GetPath(); path != "" {
			path, _, _ = strings.Cut(path, "?")
			properties["url_path"] = path
		}
		inputs.Envoy["request"] = properties
	}
	for name, peer := range map[string]*authv3.AttributeContext_Peer{"source": attributes.GetSource(), "destination": attributes.GetDestination()} {
		socket := peer.GetAddress().GetSocketAddress()
		if socket != nil {
			inputs.Envoy[name] = map[string]any{"address": socket.GetAddress(), "port": int64(socket.GetPortValue())}
		}
	}
	if sni := attributes.GetTlsSession().GetSni(); sni != "" {
		inputs.Envoy["connection"] = map[string]any{"requested_server_name": sni}
	}
	return inputs, nil
}
