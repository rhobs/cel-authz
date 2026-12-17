# cel-authz

cel-authz evaluates CEL authorization policies for Envoy. Each request
selects a tenant and a required role. CEL policies decide whether the
caller can access that scope.

Policies can use:

- Verified JWT claims.
- Trusted attributes.
- Selected Envoy request properties.

## Contents

- [Access decisions](#access-decisions)
- [Configuration](#configuration)
  - [Metadata sources](#metadata-sources)
  - [Tenants, roles, and policies](#tenants-roles-and-policies)
  - [Startup validation](#startup-validation)
- [CEL inputs](#cel-inputs)
  - [JWT claims](#jwt-claims)
  - [Attribute access](#attribute-access)
  - [Envoy properties](#envoy-properties)
  - [Execution limits](#execution-limits)
- [Run](#run)
  - [Build from source](#build-from-source)
  - [Run the container](#run-the-container)
  - [Interfaces](#interfaces)
  - [Runtime settings](#runtime-settings)
- [Connect Envoy](#connect-envoy)
- [Observability](#observability)
  - [Logs](#logs)
  - [Traces](#traces)
  - [Metrics](#metrics)
- [Development](#development)
  - [Image publishing](#image-publishing)

## Access decisions

The service selects policies by the exact tenant and role names. It
evaluates only that policy set, in configuration order.

| Condition                             | Result                           |
|---------------------------------------|----------------------------------|
| Missing, invalid, or unknown selector | Deny before CEL evaluation.      |
| Policy returns `true`                 | Allow and stop evaluation.       |
| Policy returns `false`                | Continue to the next policy.     |
| Policy evaluation fails               | Record the failure and continue. |
| No policy returns `true`              | Deny access.                     |
| Invalid metadata                      | Deny access.                     |
| Request is canceled                   | Deny access.                     |
| Request cost budget is exhausted      | Deny access.                     |

Denials return HTTP 403. A policy that reaches its own execution limit can
be skipped while request budget remains. Policies in other scopes do not
consume that budget. Failures are recorded even if a later policy allows
access.

## Configuration

Save the configuration in a YAML file:

```yaml
data_sources:
  jwt:
    namespace: envoy.filters.http.jwt_authn
  attributes:
    namespace: authz
    key: attributes
    tenant: tenant_id
    role: role

tenants:
  - name: prod-west
    roles:
      - name: metrics:read
        policies:
          - name: organization-reader
            match: >-
              has(jwt.iss) && jwt.iss == "https://issuer.example.com/" &&
              has(jwt.organization_id) && jwt.organization_id == "org-acme"
```

See [example.api.yaml](example.api.yaml) for more policies. The
[API types](pkg/api/api.go) define all configuration fields.

### Metadata sources

The `data_sources.attributes` object is required:

| Field       | Purpose                                         |
|-------------|-------------------------------------------------|
| `namespace` | Trusted attribute metadata namespace.           |
| `key`       | Key of the attributes object in that namespace. |
| `tenant`    | Attribute key used to select the tenant.        |
| `role`      | Attribute key used to select the required role. |

The `tenant` and `role` mappings name literal top-level attribute keys.
The keys must differ. Each request must supply both selector values as
nonempty strings of at most 256 bytes. Control characters and surrounding
whitespace are invalid.

The role names the permission required by the request, such as
`metrics:read`. Derive it from trusted route configuration. JWT role claims
remain identity inputs for CEL and do not select the required role.
A separate library or gateway filter can supply the normalized attributes.

The `data_sources.jwt` object is optional:

| Field       | Purpose                                               |
|-------------|-------------------------------------------------------|
| `namespace` | Envoy metadata namespace with a verified JWT payload. |

### Tenants, roles, and policies

| Entry  | Required fields    | Names must be unique within |
|--------|--------------------|-----------------------------|
| Tenant | `name`, `roles`    | The configuration file.     |
| Role   | `name`, `policies` | The tenant.                 |
| Policy | `name`, `match`    | The tenant and role pair.   |

Tenant selection does not prove that the caller has access. Each CEL
expression must check the caller's verified claims or trusted access
attributes within its configured scope.

There are no implicit global policies or wildcard fallbacks. Restrict
policy publication to each author's permitted configuration scope.

### Startup validation

The service validates the file and compiles all expressions before it
opens listeners. Startup fails for:

- Empty tenant, role, or policy lists.
- Invalid or duplicate names.
- Missing attribute source or selector mappings.
- Unknown YAML fields or multiple YAML documents.
- Invalid expressions or policy results without a Boolean type.
- JWT expressions without a configured JWT source.

Restart the service after configuration changes.

## CEL inputs

| Input        | Source                                            |
|--------------|---------------------------------------------------|
| `jwt`        | One verified provider payload.                    |
| `attributes` | The configured trusted metadata object.           |
| `envoy`      | Selected native authorization request properties. |

Nested objects, lists, and scalar types are preserved. A malformed
configured metadata object denies the request.

### JWT claims

Envoy verifies tokens before it calls cel-authz. The service does not
decode Authorization headers or verify tokens itself.

The JWT namespace must contain exactly one object when a payload is
present. The provider key is removed before evaluation. An absent verified
payload becomes an empty map.

Configure Envoy to verify all issuers permitted by the deployment. A policy
can check `jwt.iss` to select its required verified identity source.

### Attribute access

| Expression                   | Meaning                               |
|------------------------------|---------------------------------------|
| `jwt.realm_access.roles`     | Read a nested roles list.             |
| `attributes["service.name"]` | Read a literal dotted key.            |
| `attributes.enabled == true` | Return a Boolean from a dynamic flag. |

Use `has()` to guard optional fields. An unguarded missing key can cause
an evaluation error:

```cel
has(jwt.organization_id) && jwt.organization_id == "org-acme"
```

### Envoy properties

The `envoy` map exposes these properties when available:

| Property                           | Meaning                            |
|------------------------------------|------------------------------------|
| `request.method`                   | HTTP method.                       |
| `request.url_path`                 | URL path without the query string. |
| `request.host`                     | Request host.                      |
| `request.scheme`                   | Request scheme.                    |
| `request.protocol`                 | HTTP protocol.                     |
| `source.address`                   | Source socket address.             |
| `source.port`                      | Source socket port.                |
| `destination.address`              | Destination socket address.        |
| `destination.port`                 | Destination socket port.           |
| `connection.requested_server_name` | TLS server name from Envoy.        |

Source and destination fields require socket addresses. The requested
server name requires TLS session data from Envoy. The URL path retains
its external prefix. Unavailable properties are absent.

Headers, query strings, bodies, and peer certificates are not exposed.

### Execution limits

| Limit                              | Value                   |
|------------------------------------|-------------------------|
| Expression source length           | 8,192 characters.       |
| Parser recursion depth             | 64.                     |
| Nested comprehensions              | 3.                      |
| Cost per policy evaluation         | 10,000 CEL cost units.  |
| Tracked allocation per evaluation  | 1 MiB.                  |
| Cumulative policy cost per request | 100,000 CEL cost units. |
| Policies per tenant and role pair  | 256.                    |

The request budget applies only to the selected tenant and role. Limits
are checked between expressions and by each CEL program. The allocation
limit applies to tracked CEL allocations, not the whole process.

## Run

### Build from source

Install Go 1.26.12 or later and Make. Save the configuration as `api.yaml`,
then run:

```sh
make build
./bin/cel-authz -config-file=api.yaml
```

### Run the container

Images are available for Linux on amd64 and arm64.

```sh
docker pull quay.io/rhobs/cel-authz:latest
docker run --rm -p 127.0.0.1:9000:9000 -p 127.0.0.1:8080:8080 \
  -v "$(pwd)/api.yaml:/etc/cel-authz/api.yaml:ro" \
  quay.io/rhobs/cel-authz:latest -config-file=/etc/cel-authz/api.yaml
```

Each merge to `main` publishes `latest` and `sha-<full-commit-sha>` after
all CI checks pass. Use a commit tag or image digest to select a fixed
build. Pull requests build both platforms without publishing.

To build a local image, run `docker build -t cel-authz .`.

### Interfaces

| Port   | Interface                                  |
|--------|--------------------------------------------|
| `9000` | Envoy v3 external authorization over gRPC. |
| `8080` | HTTP probes and metrics.                   |

| HTTP path  | Purpose                                                  |
|------------|----------------------------------------------------------|
| `/livez`   | Liveness probe.                                          |
| `/readyz`  | Readiness probe; returns 200 while the gRPC server runs. |
| `/metrics` | Prometheus metrics.                                      |

### Runtime settings

| Flag                  | Default          | Purpose                           |
|-----------------------|------------------|-----------------------------------|
| `-config-file`        | Required         | Authorization configuration file. |
| `-grpc-addr`          | `:9000`          | gRPC listener address.            |
| `-http-addr`          | `:8080`          | HTTP listener address.            |
| `-log-level`          | `info`           | Minimum log level.                |
| `-service-name`       | `cel-authz`      | Trace service name.               |
| `-otlp-endpoint`      | `localhost:4317` | OTLP gRPC collector.              |
| `-otlp-insecure`      | `false`          | Use plaintext for OTLP.           |
| `-otlp-timeout`       | `5s`             | OTLP export timeout.              |
| `-trace-sample-ratio` | `1`              | Root trace sampling ratio.        |

Use `./bin/cel-authz -help` for all settings.

## Connect Envoy

The gRPC listener uses plaintext and trusts Envoy's inputs. Restrict access
to trusted Envoy instances.

1. Put JWT verification and trusted attribute filters before `ext_authz`.
2. Set `payload_in_metadata` in each JWT provider.
3. Use metadata namespaces that match the configuration file.
4. Configure an HTTP/2 cluster named `cel-authz` for port 9000.
5. Add the authorization filter:

```yaml
name: envoy.filters.http.ext_authz
typed_config:
  "@type": >-
    type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
  transport_api_version: V3
  failure_mode_allow: false
  grpc_service:
    envoy_grpc:
      cluster_name: cel-authz
    timeout: 0.2s
  metadata_context_namespaces:
    - envoy.filters.http.jwt_authn
    - authz
```

Only one verified payload can be present in the selected JWT namespace for
each request. Keep attribute metadata separate from caller headers. Derive
required operations from trusted route configuration.

## Observability

### Logs

Logs go to stderr. Use `-log-level=debug` for access decisions. Policy
failures are logged at error level.

| Field                 | Content                                      |
|-----------------------|----------------------------------------------|
| `decision`            | `allow` or `deny`.                           |
| `reason`              | Decision or failure category.                |
| `tenant`, `role`      | Recognized configuration names.              |
| `matched_policies`    | The matching policy, when present.           |
| `policy_errors`       | Failed policy names and fixed error reasons. |
| `trace_id`, `span_id` | Available trace correlation IDs.             |

Raw CEL errors and request values are omitted.

### Traces

Traces use OTLP gRPC. Set `-otlp-endpoint` to the collector address. TLS is
enabled by default; use `-otlp-insecure` for plaintext. The service follows
the parent trace's sampling decision. Use `-trace-sample-ratio` for root
traces.

The `ext_authz.Check` span records:

| Attribute                    | Content                                   |
|------------------------------|-------------------------------------------|
| `ext_authz.tenant`           | Recognized tenant name.                   |
| `ext_authz.role`             | Recognized required role.                 |
| `ext_authz.decision`         | `allow` or `deny`.                        |
| `ext_authz.reason`           | Decision or failure category.             |
| `ext_authz.matched_policies` | The matching policy, when present.        |
| `ext_authz.error_policies`   | Names of policies that failed evaluation. |

Each evaluated policy has a `policy.evaluate` child span:

| Attribute            | Content                               |
|----------------------|---------------------------------------|
| `authz.policy`       | Policy name.                          |
| `authz.outcome`      | `match`, `no_match`, or `error`.      |
| `cel.cost`           | Evaluation cost in CEL units.         |
| `authz.error_reason` | Fixed failure category, when present. |

Failed policies have error status on their child spans. A handled policy
error does not set error status on a successful access decision. A missing
collector does not change authorization or readiness.

JWT claims, headers, request paths, and request bodies are omitted from
telemetry.

### Metrics

The `/metrics` endpoint exposes Go and process metrics plus:

| Metric                               | Purpose                               |
|--------------------------------------|---------------------------------------|
| `cel_authz_policy_evaluations_total` | Policy matches, nonmatches, errors.   |
| `cel_authz_input_errors_total`       | Input or selector failures by reason. |

Both counters have tenant and role labels. Policy evaluations also have
policy and outcome labels. Only recognized configuration names are used.

| Selector failure                    | Tenant label      | Role label |
|-------------------------------------|-------------------|------------|
| Unknown tenant                      | Empty             | Empty      |
| Unknown role in a recognized tenant | Recognized tenant | Empty      |

Unrecognized names are omitted from metrics, logs, and traces.

A request can evaluate multiple policies within its selected scope. Policy
counters measure policy work, not request totals. Policies after the first
match and policies in other scopes are not counted.

Use Envoy metrics for request totals, transport errors, authorization
latency, and allow or deny totals.

## Development

| Command                 | Purpose                                           |
|-------------------------|---------------------------------------------------|
| `make lint`             | Check formatting and lint rules.                  |
| `make test-race`        | Run tests with the race detector.                 |
| `make test-integration` | Run tests with a real Envoy process.              |
| `make bench`            | Run authorization and tenant dispatch benchmarks. |
| `make test-fuzz`        | Fuzz the request input adapter.                   |

Integration tests require `envoy` on `PATH`.

### Image publishing

Set these GitHub Actions secrets for the repository:

| Secret          | Value                        |
|-----------------|------------------------------|
| `QUAY_USERNAME` | Quay robot account username. |
| `QUAY_PASSWORD` | Quay robot account token.    |

Give the [robot account](https://docs.quay.io/glossary/robot-accounts.html)
write access to `quay.io/rhobs/cel-authz`.
