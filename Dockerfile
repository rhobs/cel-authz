FROM golang:1.26.12 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
COPY pkg/ pkg/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" \
    -o /rhobs-ext-authz ./cmd/rhobs-ext-authz

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /rhobs-ext-authz /rhobs-ext-authz
USER 65532:65532
EXPOSE 9000 8080
ENTRYPOINT ["/rhobs-ext-authz"]
