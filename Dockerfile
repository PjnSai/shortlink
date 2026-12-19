# syntax=docker/dockerfile:1

FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY migrations ./migrations
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/shortlink ./cmd/shortlink

# Static binary on distroless: no shell, no package manager, runs as non-root.
FROM gcr.io/distroless/static-debian13:nonroot
WORKDIR /app
COPY --from=build /out/shortlink /app/shortlink
COPY config/limits.yaml config/blocked-domains.txt config/preview-bots.txt /app/config/
ENV HTTP_ADDR=0.0.0.0:8530
EXPOSE 8530
USER nonroot:nonroot
ENTRYPOINT ["/app/shortlink"]
CMD ["serve"]
