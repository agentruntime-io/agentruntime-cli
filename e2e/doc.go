// Package e2e runs `agentruntime connect` against a relay built from agentruntime-mcp-go, with a fake control
// backend, the way the relay's own edge tests do. It is its own module so the CLI's go.mod does not depend on the
// relay; run it with `cd e2e && go test ./...`.
package e2e
