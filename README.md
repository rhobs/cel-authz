# rhobs-ext-authz

rhobs-ext-authz is an authorization service for Envoy. Use a YAML file to
define which users, organizations, service accounts, and groups can access
each tenant.

Envoy verifies the JWT and supplies the tenant and required role. The
service allows the request if a matching subject has that role in the
tenant. Otherwise, Envoy returns HTTP 403. Missing or invalid inputs also
cause a denial.

## Features

- Separate role grants for each tenant.
- JWT claim mappings for multiple identity sources.
- Direct grants to principals or groups, with nested local groups.
- Nested claim paths, lists of subjects, and Boolean claim conditions.
- Policy validation at startup, including group references and cycles.
- Prometheus metrics, structured logs, and OpenTelemetry traces.

## Configuration API

The API file defines identities, groups, access grants, and request inputs:

| Field | Purpose |
| --- | --- |
| `role_mappings` | Extract subjects from JWT claims for each identity source. |
| `groups` | Combine subjects into reusable local groups. Optional. |
| `tenants` | Assign roles to subjects within each tenant. |
| `data_sources` | Select JWT claims and access attributes from metadata. |

For example, this policy gives organization `org-acme` the `metrics:read`
role in tenant `prod-west`:

```yaml
role_mappings:
  - type: jwt
    name: internal-sso
    issuer: https://issuer.example.com/
    subjects:
      - kind: principal
        namespace: organization
        claim: organization_id

tenants:
  - name: prod-west
    grants:
      - subject:
          source: internal-sso
          kind: principal
          namespace: organization
          id: org-acme
        role: metrics:read

data_sources:
  jwt:
    namespace: envoy.filters.http.jwt_authn
    key: rhobs_authz
  attributes:
    namespace: rhobs.authz
    key: attributes
    role: role
    tenant: tenant_id
```

A verified JWT from this issuer with `organization_id: org-acme` matches
that grant. The request is allowed when its access attributes contain
`tenant_id: prod-west` and `role: metrics:read`.

A subject is a principal, such as a user or organization, or a group.
The subject's `source` names the role mapping. This keeps identities from
different mappings separate, even when their IDs match. Subject namespaces
name the type of identifier, such as `organization`, `user`, or `email`.
Role names are defined by your grants.

Use `claim: [realm_access, roles]` for a nested claim and `many: true` to
map each string in a list. Add a `when` condition to require a Boolean
claim, such as `email_verified: true`, before a mapping applies.

Local groups use `kind: group` and `namespace: local`. They can contain
principals and other groups from multiple identity sources. External
members name their `source`; local group references omit it. A role
granted to a group also applies to members of its nested groups. Group
cycles cause startup to fail.

See [example.api.yaml](example.api.yaml) for a complete example with
users, organizations, service accounts, conditional email mappings, and
group grants. The [API types](pkg/api/api.go) define the YAML fields.

## Run

To build the binary, install Go 1.26.12 or later and Make. Save your API
configuration as `api.yaml`, then run:

```sh
make build
./bin/rhobs-ext-authz -api-config=api.yaml
```

Or build and run the container with your API file mounted read-only:

```sh
docker build -t rhobs-ext-authz .
docker run --rm -p 127.0.0.1:9000:9000 -p 127.0.0.1:8080:8080 \
  -v "$(pwd)/api.yaml:/etc/rhobs-ext-authz/api.yaml:ro" \
  rhobs-ext-authz -api-config=/etc/rhobs-ext-authz/api.yaml
```

The service reads and validates the API file at startup. Restart it after
policy changes. Invalid configuration causes startup to fail.

| Port | Interface |
| --- | --- |
| `9000` | Envoy v3 external authorization over gRPC |
| `8080` | `/livez`, `/readyz`, and `/metrics` over HTTP |

Use `-grpc-addr` and `-http-addr` to change the listen addresses.
Readiness reports HTTP 200 while the gRPC server runs. Use
`./bin/rhobs-ext-authz -help` for all settings.

## Connect Envoy

The gRPC listener uses plaintext and trusts the claims and attributes
that Envoy supplies. Restrict access to trusted Envoy instances.

Put JWT verification and the filter that sets access attributes before
`ext_authz`. Set the JWT filter's `payload_in_metadata` to `rhobs_authz`.
For the API example above, send access attributes under the `attributes`
key in the `rhobs.authz` metadata namespace.

Configure an HTTP/2 cluster named `rhobs-ext-authz` for port 9000, then
add the authorization filter:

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
    - rhobs.authz
```

Use the metadata namespaces and keys from your API file. Derive the
required role from trusted route configuration. Limit tenant values to
keep the number of metric series bounded.

## Observability

The `/metrics` endpoint exposes Go and process metrics, authorization
checks by tenant and decision (`jwt_ext_authz_total`), and input or policy
errors by tenant and reason (`jwt_ext_authz_errors_total`). A normal denial
due to a missing grant is not an error. Use Envoy metrics for RPC latency.

Logs go to stderr. Use `-log-level=debug` to see individual access
decisions. Logs omit JWT payloads, headers, subject IDs, and query strings.

Traces go to an OTLP gRPC collector. Set `-otlp-endpoint` to the collector
address. TLS is enabled by default; use `-otlp-insecure` for plaintext.
The service follows the parent trace's sampling decision. Use
`-trace-sample-ratio` to control sampling when there is no parent trace.
A missing collector does not affect authorization or readiness.

Subject IDs are omitted from traces by default. Enable
`-trace-include-subjects` only if your trace storage permits user IDs and
email addresses.

## Development

Run `make lint` and `make test-race` for local checks. Install `envoy` on
`PATH` and run `make test-integration` for tests with a real Envoy process.
Use `make bench` for authorization benchmarks and `make update-golden` to
update the policy fixtures after an intentional policy format change.
