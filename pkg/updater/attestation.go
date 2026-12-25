package updater

import (
	"bufio"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"opennofrp/pkg/winsec"
)

//go:embed release.sh
var rawReleaseScript string

//go:embed release.ps1
var rawReleasePowerShellScript string

// ReleaseScript contains the equivalent release verification helpers for
// the generated Linux and macOS bootstrap scripts. Line endings are normalized
// to LF so Windows checkouts never break POSIX shell consumers.
var ReleaseScript = normalizeLF(rawReleaseScript)

// ReleasePowerShellScript contains the equivalent release verification helpers
// for Windows PowerShell installers and panel onboarding scripts.
var ReleasePowerShellScript = normalizeLF(rawReleasePowerShellScript)

func normalizeLF(s string) string {
	return strings.ReplaceAll(s, "\r\n", "\n")
}

func resolveGHBinary() string {
	return resolveGHBinaryForOS(runtime.GOOS, exec.LookPath, os.Getenv, os.Stat)
}

func resolveGHBinaryForOS(
	goos string,
	lookPath func(string) (string, error),
	getenv func(string) string,
	stat func(string) (os.FileInfo, error),
) string {
	if p, err := lookPath("gh"); err == nil && p != "" {
		return p
	}
	if goos == "windows" {
		seen := make(map[string]struct{}, 3)
		for _, envKey := range []string{"ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"} {
			base := strings.TrimSpace(getenv(envKey))
			if base == "" {
				continue
			}
			candidate := filepath.Join(base, "GitHub CLI", "gh.exe")
			norm := strings.ToLower(candidate)
			if _, dup := seen[norm]; dup {
				continue
			}
			seen[norm] = struct{}{}
			if info, err := stat(candidate); err == nil && !info.IsDir() {
				return candidate
			}
		}
	}
	return "gh"
}

const (
	releaseManifest = "release-manifest.txt"
	releaseBundle   = "release-attestation.jsonl"
	maxAssetSize    = 200 << 20
)

type assetDigest struct {
	size int64
	hex  string
}

func createSecureAttestationTempDir() (string, error) {
	var candidates []string
	if customDir := strings.TrimSpace(os.Getenv("OPENNOFRP_UPDATER_TMPDIR")); customDir != "" {
		if err := winsec.EnsurePrivateDir(customDir); err == nil {
			candidates = append(candidates, customDir)
		}
	}
	if execPath, err := executablePath(); err == nil && execPath != "" {
		if execDir := filepath.Dir(execPath); execDir != "" {
			candidates = append(candidates, execDir)
		}
	}
	// 最后回退至系统临时目录
	candidates = append(candidates, "")
	return createSecureTempDir(candidates, "opennofrp-attestation-*")
}

func createSecureTempDir(candidates []string, pattern string) (string, error) {
	var lastErr error
	seen := make(map[string]struct{}, len(candidates))
	for _, base := range candidates {
		key := base
		if key != "" {
			key = strings.ToLower(filepath.Clean(key))
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}

		dir, err := os.MkdirTemp(base, pattern)
		if err != nil {
			lastErr = err
			continue
		}
		if err := winsec.RestrictDir(dir); err != nil {
			_ = os.RemoveAll(dir)
			lastErr = err
			continue
		}
		return dir, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("updater: no writable temp directory candidate available")
	}
	return "", lastErr
}

func fetchVerifiedDigest(ctx context.Context, base, tag, asset string) (assetDigest, error) {
	dir, err := createSecureAttestationTempDir()
	if err != nil {
		return assetDigest{}, err
	}
	defer os.RemoveAll(dir)
	for _, name := range []string{releaseManifest, releaseBundle} {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return assetDigest{}, err
		}
		err = downloadBounded(ctx, f, base+"/"+name, 20*time.Second, 1<<20)
		closeErr := f.Close()
		if err != nil {
			return assetDigest{}, err
		}
		if closeErr != nil {
			return assetDigest{}, closeErr
		}
	}

	verifyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	manifest := filepath.Join(dir, releaseManifest)
	ghBin := resolveGHBinary()
	cmd := exec.CommandContext(verifyCtx, ghBin, "attestation", "verify", manifest,
		"--hostname", "github.com", "--repo", GitHubRepo, "--bundle", filepath.Join(dir, releaseBundle),
		"--signer-workflow", GitHubRepo+"/.github/workflows/release.yml",
		"--source-ref", "refs/tags/"+tag, "--deny-self-hosted-runners")
	cmd.Env = append(os.Environ(), "GH_PROMPT_DISABLED=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		return assetDigest{}, fmt.Errorf("release attestation verification (GitHub CLI required): %w: %s", err, out)
	}

	f, err := os.Open(manifest)
	if err != nil {
		return assetDigest{}, err
	}
	defer f.Close()
	return readAssetDigest(f, asset)
}

func readAssetDigest(r io.Reader, asset string) (assetDigest, error) {
	var digest assetDigest
	scan := bufio.NewScanner(r)
	for scan.Scan() {
		fields := strings.Fields(scan.Text())
		if len(fields) != 3 || fields[2] != asset {
			continue
		}
		if digest.size != 0 {
			return assetDigest{}, fmt.Errorf("duplicate release asset %s", asset)
		}
		size, err := strconv.ParseInt(fields[1], 10, 64)
		hash, hexErr := hex.DecodeString(fields[0])
		if err != nil || size < 1 || size > maxAssetSize || hexErr != nil || len(hash) != sha256.Size {
			return assetDigest{}, fmt.Errorf("invalid release manifest entry for %s", asset)
		}
		digest = assetDigest{size, strings.ToLower(fields[0])}
	}
	if err := scan.Err(); err != nil {
		return assetDigest{}, err
	}
	if digest.size == 0 {
		return assetDigest{}, fmt.Errorf("missing release manifest entry for %s", asset)
	}
	return digest, nil
}

func (d assetDigest) verify(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, d.size+1))
	if err != nil {
		return err
	}
	if n != d.size || hex.EncodeToString(hash.Sum(nil)) != d.hex {
		return fmt.Errorf("download size or SHA-256 digest differs from signed release")
	}
	return nil
}
