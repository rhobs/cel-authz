# rhobs-ext-authz

This project is a Go service for Envoy v3 external authorization over gRPC.
Each `Check` request uses the API mapping and Casbin policy to decide
whether to allow access.

## Example API mapping

[example.api.yaml](example.api.yaml) maps JWT claims to subjects and
assigns roles to subjects or groups for each tenant. A role is supplied
in the authorization attributes sent to the service.

Declare each tenant once in the `tenants` list. Each entry has a unique
`name` and a `grants` list. Each grant assigns one `role` to one `subject`
in that tenant. For an existing API file, move each top-level grant into
its tenant's `grants` list and remove the grant's `tenant` field.

Each external subject reference must have a `source` field. Set it to
the `name` of a role mapping, such as `source: internal-sso`. This applies
to grant subjects and group members. The source separates identities
from different mappings, even when their kind, namespace, and ID match.
Add this field to existing external subject references before startup.
Missing or unknown sources cause startup to fail.

Local group references use `kind: group` and `namespace: local`.
They must not have a `source`. A local group can contain members from
multiple sources. Each external member must name its source.
JWT subject mappings must not use the local group namespace.

Use `-max-hierarchy-level` to set the maximum number of membership links
in a policy chain. The default is 10. Count each link from a subject to
a group and the final link to a role. For example,
`alice -> readers -> metrics:read` has two links. The default permits
nine nested local groups between an external subject and its role.
Startup fails if any policy chain exceeds the limit. Increase the limit
to support deeper chains. The value must be positive.

The `pkg/api` package defines the YAML API types. At startup, the server
validates the API file. It uses `internal/pkg/casbin.Compile` to build
a Casbin model and CSV policy from groups and grants. Grant role names
define the roles in the policy. The model separates tenants. The server
loads the policy into an enforcer in memory. The enforcer expects this
request:

```text
Enforce(SubjectKey(subject), tenant, RoleKey(requiredRole))
```

The Casbin model is embedded from `internal/pkg/casbin/model.conf`
at build time. Rebuild the service after you change this file.

`internal/pkg/authz.ResolveInputs` reads JWT claims and authorization
attributes from filter metadata in a `CheckRequest`. It maps JWT claims
to subjects and reads the tenant and role from the attributes object.
The `Check` handler checks each subject against the policy in memory.
It allows the request when one subject has the role in the tenant.

Configure `data_sources.jwt` with the namespace and key of the JWT
claims in filter metadata. Configure `data_sources.attributes` with the
namespace and key of an attributes object. The `role` and `tenant`
settings name the fields in that object. For example, `role: role` reads
the role from the `role` field, and `tenant: tenant_id` reads the tenant
from the `tenant_id` field. Both values must be non-empty strings.

The role value must match a role assigned by a grant for the tenant.
Envoy must verify the JWT before it sends the claims. The JWT metadata
value can be an object or a string that contains a JSON object.
The `iss` claim must match a configured role mapping issuer exactly.

## Check results

An allowed check returns status `OK` and an `OkResponse`. If no subject
has the required role, the check returns `PermissionDenied` and tells
Envoy to send HTTP 403 with `Access denied` in the body.

Missing or invalid inputs also cause an HTTP 403 response. The body says
`Invalid authorization context`. If the policy engine cannot evaluate
a check, Envoy sends HTTP 403 with `Access denied`. Traces record input
failure details and use a generic message for policy evaluation errors.

## Run

To build the binary, install Go 1.26.12 or later and Make.

```sh
make build
./bin/rhobs-ext-authz -api-config=example.api.yaml
```

To use Docker, build the image and mount the API file:

```sh
docker build -t rhobs-ext-authz .
docker run --rm -p 127.0.0.1:9000:9000 -p 127.0.0.1:8080:8080 \
  -v "$(pwd)/example.api.yaml:/etc/rhobs-ext-authz/api.yaml:ro" \
  rhobs-ext-authz -api-config=/etc/rhobs-ext-authz/api.yaml
```

The gRPC service listens on `:9000`. The HTTP server listens on
`:8080` and provides:

- `/livez`: Returns HTTP 200 while the HTTP server runs.
- `/readyz`: Returns HTTP 200 while the gRPC server runs. Otherwise,
  it returns HTTP 503.
- `/metrics`: Exposes Go and process metrics and these counters:
  - `jwt_ext_authz_total{decision="...",tenant="..."}`
  - `jwt_ext_authz_errors_total{reason="...",tenant="..."}`

Use Envoy's filter and upstream cluster metrics for traffic and RPC
latency. The total counter includes all checks, including errors. The
`decision` label is `allow` or `deny`. The errors counter includes input
and policy evaluation failures, such as `invalid_tenant` and
`evaluation_error`. A normal denial due to a missing grant is not an error.
The `reason` label uses the fixed failure names. The `tenant` label uses
the resolved tenant value. It is empty when no tenant was resolved.
There are no subject, role, or error message labels.

Set the `-api-config` flag. The server reads the file once at startup.
Startup fails before either listener opens if the file cannot be read.
It also fails if the YAML or API values are invalid, or if Casbin
cannot load the policy.

Use these flags to change the server settings:

| Flag | Default | Purpose |
| --- | --- | --- |
| `-api-config` | required | API YAML file |
| `-max-hierarchy-level` | `10` | Maximum membership links per policy chain |
| `-grpc-addr` | `:9000` | gRPC listen address |
| `-http-addr` | `:8080` | Probe and metrics listen address |
| `-log-level` | `info` | Minimum log level: debug, info, warn, error |
| `-service-name` | `rhobs-ext-authz` | Trace service name |
| `-otlp-endpoint` | `localhost:4317` | OTLP gRPC collector address |
| `-otlp-insecure` | `false` | Use plaintext OTLP |
| `-otlp-timeout` | `5s` | OTLP export timeout |
| `-trace-sample-ratio` | `1` | Root trace sample ratio (0 to 1) |
| `-trace-include-subjects` | `false` | Include subject IDs in spans |

## Logging

The service writes structured text logs to stderr with `slog`.
Set `-log-level` to `debug`, `info`, `warn`, or `error`. The default is
`info`. Startup logs include policy counts and listener addresses.
Shutdown logs include warnings if a graceful stop fails.

Each authorization check has one debug log with its decision, reason,
tenant, role, and trace and span IDs. Policy evaluation failures use the
error level. Normal denials and invalid requests stay at debug.
Use Envoy's authorization cluster metrics for request durations.
Input failures use specific reasons: `invalid_request`, `invalid_attributes`,
`invalid_tenant`, `invalid_role`, `invalid_jwt`, `unknown_issuer`, or
`no_subjects`. The HTTP 403 response keeps the generic error message.
Logs omit JWT payloads, request headers, subject IDs, and query strings.
Use the trace ID to find more detail in the trace.

Probe and metrics requests do not produce access logs. HTTP server
errors and OpenTelemetry errors also use `slog`.

## Tracing

Enable tracing in Envoy's HTTP connection manager and use its
OpenTelemetry tracer. Envoy sends W3C trace context in the `ext_authz`
gRPC metadata. The service sends spans to an OTLP gRPC collector.

Authorization spans include the decision, failure reason, tenant,
required role, JWT issuer, HTTP method, and `ext_authz.subject_count`.
They omit subject IDs by default. Set `-trace-include-subjects` to include
`ext_authz.subject_keys`, `ext_authz.matched_subject` for an allowed check,
and `ext_authz.error_subject` for a policy evaluation error. These fields
can contain user IDs and email addresses. Enable them only when access
to trace storage and its retention policy permit this data.

Authorization spans omit request paths, query strings, request headers,
and raw JWT payloads with either setting. Policy evaluation errors use
the message `policy evaluation failed` with either setting. The flag
applies only to authorization spans. Configure Envoy's trace fields
separately.

To use a local collector without TLS, run:

```sh
./bin/rhobs-ext-authz -api-config=example.api.yaml \
  -otlp-endpoint=localhost:4317 -otlp-insecure
```

The collector connection uses TLS unless you set `-otlp-insecure`.
The service follows Envoy's sampling decision when a parent trace is
present. Use `-trace-sample-ratio` to control sampling only for traces
without a parent. A value of 0 still permits spans for a sampled parent.
A missing collector does not affect authorization checks or readiness.

## Envoy and Kubernetes

Envoy is the trust boundary for this service. It authenticates each
request before it calls `ext_authz`. Requests that fail authentication
do not reach the authorization service.

The gRPC listener is for trusted Envoy instances only. The deployment
must enforce this access restriction. The service uses plaintext gRPC
and trusts the JWT claims and authorization attributes that Envoy sends.

Envoy must limit the set of tenant values sent to the service. The
service uses each tenant value as a metric label, including for denied
checks. This restriction keeps the number of metric series bounded.

Configure an Envoy HTTP/2 cluster named `rhobs-ext-authz` for the
plaintext gRPC service on port 9000. Point the `ext_authz` filter at
this cluster. Forward both filter metadata namespaces from
`data_sources` in the API file:

```yaml
name: envoy.filters.http.ext_authz
typed_config:
  "@type": >-
    type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
  transport_api_version: V3
  failure_mode_allow: false
  grpc_service:
    envoy_grpc:
      cluster_name: rhobs-ext-authz
    timeout: 0.2s
  metadata_context_namespaces:
    - envoy.filters.http.jwt_authn
    - REPLACE_WITH_FILTER_METADATA_NAMESPACE
```

Replace the attributes namespace with the value from your API file.
Put the JWT verification filter and the filter that sets authorization
attributes before `ext_authz`. These filters must supply both metadata
objects. Set the JWT filter's `payload_in_metadata` to the JWT source
key, such as `rhobs_authz`. Derive the required role from trusted route
configuration. Validate tenant values before you send them to this service.
The complete test configuration is in
`internal/pkg/server/testdata/envoy.yaml.tmpl`.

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
checks formatting and runs the linter. `make test` runs the Go tests,
including the server integration test. `make update-golden` updates
the Casbin golden files in `internal/pkg/casbin/testdata`.

Run `make test-race` to check for data races. The tests include concurrent
authorization checks with a shared policy enforcer and metrics registry.
CI runs the race checks, lint, and build. A separate CI job installs
Envoy 1.39.4 and runs the Envoy integration tests.

Run `make bench` to measure check time and memory allocations. The
benchmarks use 10 or 1,000 grants and one or ten subjects. They check
both a grant on the last subject and a denial. Setup time is excluded.
The measurements include input resolution, policy evaluation, and
metrics. Tracing is disabled. The measurements exclude gRPC transport
and JWT verification.
Benchmarks run only when requested and do not set CI performance limits.

Install `envoy` on `PATH` and run `make test-integration` to include
the tests with a real Envoy process. These tests use the `integration`
build tag and the config in `internal/pkg/server/testdata/envoy.yaml.tmpl`.
They check JWT verification, access decisions, and trace propagation.
The test services use local ports and a generated signing key.
