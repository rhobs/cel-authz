package authz

import (
	"google.golang.org/protobuf/proto"
	"testing"

	"cel-authz/pkg/api"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
)

func TestInputTypesAndNativeProperties(t *testing.T) {
	r := newRequest(t)
	r.Attributes.MetadataContext.FilterMetadata["authz.test"] = object(t, map[string]any{"attributes": map[string]any{"nested": map[string]any{"active": true}, "list": []any{"a", 2.0}, "service.name": "metrics", "tenant_id": "prod-west", "role": "metrics:read"}})
	r.Attributes.Source = &authv3.AttributeContext_Peer{Address: &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{Address: "127.0.0.1", PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: 1234}}}}}
	r.Attributes.TlsSession = &authv3.AttributeContext_TLSSession{Sni: "metrics.test"}
	inputs, err := ResolveInputs(loadConfig(t).DataSources, r)
	if err != nil {
		t.Fatal(err)
	}
	if inputs.Attributes["nested"].(map[string]any)["active"] != true || len(inputs.Attributes["list"].([]any)) != 2 || inputs.Attributes["service.name"] != "metrics" {
		t.Fatal("metadata types were not preserved")
	}
	request := inputs.Envoy["request"].(map[string]any)
	if request["method"] != "GET" || request["url_path"] != "/metrics/query" {
		t.Fatal("invalid native request properties")
	}
	for _, key := range []string{"headers", "query", "path", "body"} {
		if _, ok := request[key]; ok {
			t.Fatalf("exposed %s", key)
		}
	}
	if inputs.Envoy["source"].(map[string]any)["port"] != int64(1234) || inputs.Envoy["connection"].(map[string]any)["requested_server_name"] != "metrics.test" {
		t.Fatal("invalid connection properties")
	}
}
func TestAmbiguousOrMalformedJWT(t *testing.T) {
	for _, payload := range []map[string]any{{"a": map[string]any{}, "b": map[string]any{}}, {"provider": "private-input"}, {"provider": nil}} {
		r := newRequest(t)
		r.Attributes.MetadataContext.FilterMetadata["envoy.filters.http.jwt_authn"] = object(t, payload)
		if _, err := ResolveInputs(loadConfig(t).DataSources, r); err != ErrInvalidMetadata {
			t.Fatal("accepted ambiguous or malformed JWT payload")
		}
	}
}
func TestOptionalJWTAndRequiredSelectors(t *testing.T) {
	request := newRequest(t)
	delete(request.Attributes.MetadataContext.FilterMetadata, "envoy.filters.http.jwt_authn")
	inputs, err := ResolveInputs(loadConfig(t).DataSources, request)
	if err != nil || len(inputs.JWT) != 0 || inputs.Tenant != "prod-west" || inputs.Role != "metrics:read" {
		t.Fatal("invalid selectors or missing JWT handling")
	}
	if _, err := ResolveInputs(loadConfig(t).DataSources, &authv3.CheckRequest{Attributes: &authv3.AttributeContext{}}); err != ErrInvalidTenant {
		t.Fatal("accepted missing tenant")
	}
	if _, err := ResolveInputs(api.DataSources{}, nil); err != ErrInvalidRequest {
		t.Fatal("accepted nil request")
	}
}
func FuzzResolveInputs(f *testing.F) {
	seed, err := proto.Marshal(newRequest(f))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte{})
	sources := loadConfig(f).DataSources
	f.Fuzz(func(t *testing.T, data []byte) {
		request := new(authv3.CheckRequest)
		if err := proto.Unmarshal(data, request); err != nil {
			return
		}
		_, _ = ResolveInputs(sources, request)
	})
}
