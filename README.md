# rhobs-authz-new

This is a Go scaffold for Envoy's v3 external authorization gRPC service. Every `Check` request currently returns an allow decision. No authorization policy is enforced yet.

## Example API mapping

[example.api.yaml](example.api.yaml) groups upstream paths and HTTP methods under the read and write roles for metrics, logs, traces, alerts, and silences. Each role may list the paths and methods that require it; a path can appear under both roles with different methods. The paths are illustrative, and `{id}` represents one resource identifier. Envoy includes the upstream path and method in its `CheckRequest`.

The `pkg/api` package defines the YAML API types. At startup, the server validates the API file and uses `internal/pkg/casbin.Compile` to convert role names, groups, and grants into a tenant-aware Casbin model and CSV policy. It loads the policy into an in-memory enforcer whose request is `Enforce(SubjectKey(subject), tenant, RoleKey(requiredRole))`. `internal/pkg/authz.ResolveInputs` can now resolve an Envoy `CheckRequest` into a tenant, role key, and subject keys using the configured data sources, routes, and JWT claim mappings. `Check` still allows every request until these inputs are connected to Casbin enforcement.

Set `attributes.context_extensions["role"]` to a role name such as `metrics:read` to select it directly. A non-empty role takes precedence over method and path, even if the name is not configured. The compiled Casbin policy rejects unknown roles once `Check` uses it. When the value is missing or empty, role resolution uses the configured method and path sources. Supply the extension from trusted Envoy configuration because it overrides route matching. Roles used only through the context extension can omit `paths`:

```yaml
resources:
  - name: metrics
    roles:
      read:
        name: "metrics:read"
```

If no roles have paths, `data_sources` can omit `method_source` and `path_source`. Both sources remain required when any role has paths. Tenant and JWT payload sources are always required.

`request_attribute` supports `request.http.method`, `request.http.path`, and `request.url_path` (the path without its query string). JWT payload sources accept a JSON object string or an object in Envoy dynamic metadata. Envoy must verify the JWT before supplying its claims; the resolver requires an exact match between the `iss` claim and a configured role mapping issuer.

## Run

Go 1.26 and Make are required.

```sh
make build
./bin/rhobs-authz -api-config=example.api.yaml
```

The gRPC authorization service listens on `:9000`. An HTTP server on `:8080` serves:

- `/livez`: liveness, HTTP 200 while the HTTP server is running
- `/readyz`: readiness, HTTP 200 while the gRPC server is serving; otherwise HTTP 503
- `/metrics`: Prometheus metrics, including `ext_authz_checks_total{decision="allow"}` and `ext_authz_check_duration_seconds`

The `-api-config` flag is required. Startup fails before either listener opens if the file cannot be read, contains invalid YAML or API values, or cannot be loaded as a Casbin policy. The file is loaded once at startup.

Use flags to change the listen addresses and tracing settings:

| Flag                  | Default          | Purpose                               |
|-----------------------|------------------|---------------------------------------|
| `-api-config`         | required         | Authorization API YAML path           |
| `-grpc-addr`          | `:9000`          | gRPC listen address                   |
| `-http-addr`          | `:8080`          | Probe and metrics listen address      |
| `-service-name`       | `rhobs-authz`    | Trace service name                    |
| `-otlp-endpoint`      | `localhost:4317` | OTLP gRPC collector address           |
| `-otlp-insecure`      | `false`          | Use plaintext instead of TLS for OTLP |
| `-otlp-timeout`       | `5s`             | OTLP export timeout                   |
| `-trace-sample-ratio` | `1`              | Root trace sample ratio, from 0 to 1  |

## Tracing

Each `Check` creates an `ext_authz.Check` span. Trace context is read from incoming gRPC metadata and from the HTTP headers in Envoy's `CheckRequest`, when present. Spans are exported over OTLP gRPC. For a local plaintext collector, run:

```sh
./bin/rhobs-authz -api-config=example.api.yaml -otlp-endpoint=localhost:4317 -otlp-insecure
```

The collector connection uses TLS unless `-otlp-insecure` is set. The default sampler records all checks. A missing collector does not affect authorization checks or readiness.

## Envoy and Kubernetes

Configure an Envoy HTTP/2 cluster named `rhobs-authz` to reach the plaintext gRPC service on port 9000, then point the ext_authz filter at that cluster:

```yaml
name: envoy.filters.http.ext_authz
typed_config:
  "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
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

Scrape `http://<pod-ip>:8080/metrics`. Readiness depends on the gRPC listener, not on collector availability.

## Development

`make tools` builds the pinned golangci-lint Go tool. `make lint` checks formatting and runs the linter. `make test` runs all tests, including the server integration test. `make update-golden` refreshes the Casbin golden files in `internal/pkg/casbin/testdata`.
