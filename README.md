# rhobs-authz-new

This project is a Go service for Envoy v3 external authorization over gRPC.
Each `Check` request uses the API mapping and Casbin policy to decide
whether to allow access.

## Example API mapping

[example.api.yaml](example.api.yaml) defines read and write roles for
metrics, logs, traces, alerts, and silences. Each role lists the HTTP
paths and methods that require it. A path can require different roles
for different methods. These paths are examples. `{id}` stands for one
resource ID. Envoy sends the upstream path and method in its
`CheckRequest`.

The `pkg/api` package defines the YAML API types. At startup, the server
validates the API file. It uses `internal/pkg/casbin.Compile` to build
a Casbin model and CSV policy from roles, groups, and grants. The model
separates tenants. The server loads the policy into an enforcer in
memory. The enforcer expects this request:

```text
Enforce(SubjectKey(subject), tenant, RoleKey(requiredRole))
```

`internal/pkg/authz.ResolveInputs` gets the tenant, required role key,
and subject keys from a `CheckRequest`. It uses the configured data
sources and JWT claim mappings. The `Check` handler checks each subject
against the policy in memory. It allows the request when one subject has
the required role in the tenant.

For a direct gRPC query, supply a tenant and JWT payload through the
configured sources. Set these `CheckRequest` context extensions:

- `attributes.context_extensions["resource"]`: `metrics`
- `attributes.context_extensions["action"]`: `read`

Configure `resource_source.any_of` and `action_source.any_of` to read
these extensions, as the example shows. The resolver uses the name of
the `read` role for the `metrics` resource. It does not match an HTTP
route when both values are present, even if the request has an HTTP
method and path.

Resolution fails if the resource or action is unknown. It also fails
if you send only one of these values.

For a proxied request, omit the resource and action. The resolver reads
`attributes.request.http.method` and `attributes.request.http.path`.
It removes the query string from the path, then matches a route and its
role. A missing method or path fails resolution. The resolver does not
treat the `role` context extension as a special input.

The tenant and JWT payload source lists are always required. Each
`any_of` list uses the first value that is not empty. The resource and
action source lists are optional, but you must configure both or
neither. Roles need paths when you have no resource and action source
pair. Both request types use the configured tenant and JWT payload
sources.

The `request_attribute` source supports `request.http.method`,
`request.http.path`, and `request.url_path`. The `request.url_path`
value is the path without its query string. A JWT payload source can
read an object from Envoy dynamic metadata. It can also read a string
that contains a JSON object. Envoy must verify the JWT before it sends
the claims.
The `iss` claim must match a configured role mapping issuer exactly.

## Check results

An allowed check returns status `OK` and an `OkResponse`. If no subject
has the required role, the check returns `PermissionDenied` and tells
Envoy to send HTTP 403 with `Access denied` in the body.

Missing or invalid inputs also cause an HTTP 403 response. The body says
`Invalid authorization context`. If the policy engine cannot evaluate
a check, Envoy sends HTTP 403 with `Access denied`. The trace
records the specific error. Denied responses include an
`x-rhobs-authz-trace-id` header when a trace ID is available.

## Run

Go 1.26 and Make are required.

```sh
make build
./bin/rhobs-authz -api-config=example.api.yaml
```

The gRPC service listens on `:9000`. The HTTP server listens on
`:8080` and provides:

- `/livez`: Returns HTTP 200 while the HTTP server runs.
- `/readyz`: Returns HTTP 200 while the gRPC server runs. Otherwise,
  it returns HTTP 503.
- `/metrics`: Exposes Prometheus metrics, including
  `ext_authz_checks_total{decision="allow"}`,
  `ext_authz_checks_total{decision="deny"}`, and
  `ext_authz_check_duration_seconds`.

Set the `-api-config` flag. The server reads the file once at startup.
Startup fails before either listener opens if the file cannot be read.
It also fails if the YAML or API values are invalid, or if Casbin
cannot load the policy.

Use these flags to change the listen addresses and tracing settings:

| Flag | Default | Purpose |
| --- | --- | --- |
| `-api-config` | required | API YAML file |
| `-grpc-addr` | `:9000` | gRPC listen address |
| `-http-addr` | `:8080` | Probe and metrics listen address |
| `-service-name` | `rhobs-authz` | Trace service name |
| `-otlp-endpoint` | `localhost:4317` | OTLP gRPC collector address |
| `-otlp-insecure` | `false` | Use plaintext OTLP |
| `-otlp-timeout` | `5s` | OTLP export timeout |
| `-trace-sample-ratio` | `1` | Root trace sample ratio (0 to 1) |

## Tracing

Enable tracing in Envoy's HTTP connection manager and use its
OpenTelemetry tracer. Envoy sends W3C trace context in the `ext_authz`
gRPC metadata. The service sends spans to an OTLP gRPC collector.

To use a local collector without TLS, run:

```sh
./bin/rhobs-authz -api-config=example.api.yaml \
  -otlp-endpoint=localhost:4317 -otlp-insecure
```

The collector connection uses TLS unless you set `-otlp-insecure`.
Use `-trace-sample-ratio` to control sampling for new traces. A missing
collector does not affect authorization checks or readiness.

## Envoy and Kubernetes

Configure an Envoy HTTP/2 cluster named `rhobs-authz` for the
plaintext gRPC service on port 9000. Point the `ext_authz` filter at
this cluster:

```yaml
name: envoy.filters.http.ext_authz
typed_config:
  "@type": >-
    type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
  failure_mode_allow: false
  grpc_service:
    envoy_grpc:
      cluster_name: rhobs-authz
    timeout: 0.2s
```

Use the HTTP port for Kubernetes probes and Prometheus scraping:

```yaml
ports:
  - name: authz
    containerPort: 9000
  - name: admin
    containerPort: 8080
livenessProbe:
  httpGet:
    path: /livez
    port: admin
readinessProbe:
  httpGet:
    path: /readyz
    port: admin
```

Scrape `http://<pod-ip>:8080/metrics`. Readiness depends on the gRPC
listener. It does not depend on the collector.

## Development

`make tools` builds the required `golangci-lint` version. `make lint`
checks formatting and runs the linter. `make test` runs all tests,
including the server integration test. `make update-golden` updates
the Casbin golden files in `internal/pkg/casbin/testdata`.
