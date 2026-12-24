//go:build !linux && !windows

package updater

import "context"

func maybeRestartInstalledService(ctx context.Context, component, execPath string) (bool, error) {
	return false, nil
}
