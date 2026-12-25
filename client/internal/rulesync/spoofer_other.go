//go:build !linux && !darwin && !windows

package rulesync

import (
	"context"
	"net"

	"opennofrp/pkg/protocol"
)

type platformSource struct{}

// Close releases platform-specific source-IP resources (no-op on fallback platforms).
func (r *Reconciler) Close() error { return nil }

func (r *Reconciler) dialPreservingSource(_ context.Context, _ protocol.Rule, _ protocol.StreamMetadata, _ string) (net.Conn, error) {
	return nil, nil
}

func (r *Reconciler) dialSpoofedUDP(_ context.Context, _ protocol.Rule, _ protocol.StreamMetadata) (net.Conn, error) {
	return nil, nil
}
