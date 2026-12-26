package server

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"filippo.io/age"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/eventchain"
	"github.com/nasi-lemak/armada/internal/store"
)

// Restoring a backup (GET /api/v1/backup, armadactl backup): extract it
// into a fresh data directory and check the result can run, before
// starting a server on it. VerifyBackup does the same in a temporary
// directory, to test backups without touching anything.

// RestoreInfo describes a restored or verified backup.
type RestoreInfo struct {
	SchemaVersion int
	Devices       int
	Releases      int
	Users         int
	Artifacts     int
	// SigningKey identifies the release-signing key (SHA-256 of the public
	// key): devices that pinned a key need this same one.
	SigningKey string
	// ActivityLog is the activity log's hash chain as restored.
	ActivityLog *api.EventChainStatus
}

var artifactName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// backupFiles are the files a backup holds besides artifacts.
var backupFiles = []string{"armada.db", "signing.key", "license.key", "secrets.key"}

// RestoreBackup extracts a backup into dataDir, which must be empty or not
// exist yet, and checks it. If anything fails, what was written is removed.
func RestoreBackup(archive io.Reader, dataDir string) (*RestoreInfo, error) {
	marker := filepath.Join(dataDir, restoreMarker)
	if _, err := os.Stat(marker); err == nil {
		// An earlier restore was cut short: nothing in here is of use, and
		// no server has run on it.
		if err := cleanDirExcept(dataDir, restoreMarker); err != nil {
			return nil, fmt.Errorf("clearing what an interrupted restore left: %w", err)
		}
	} else if entries, err := os.ReadDir(dataDir); err == nil && len(entries) > 0 {
		return nil, fmt.Errorf("%s is not empty: restore into a new data directory (stop the server, move the old one aside)", dataDir)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	if err := writeFileDurable(marker, []byte("A backup is being restored into this folder. If no restore is running, it was interrupted: run it again.\n")); err != nil {
		return nil, err
	}
	info, err := restoreInto(archive, dataDir)
	if err == nil {
		// Everything on disk first, then the marker goes.
		if err = syncTree(dataDir); err == nil {
			if err = os.Remove(marker); err == nil {
				err = syncDir(dataDir)
			}
		}
	}
	if err != nil {
		// The marker goes last: while anything is left, it says what that is.
		if cerr := cleanDirExcept(dataDir, restoreMarker); cerr != nil {
			return nil, fmt.Errorf("%w (and not all partly restored files could be removed: %v)", err, cerr)
		}
		os.Remove(marker)
		return nil, fmt.Errorf("%w (the partly restored files were removed)", err)
	}
	return info, nil
}

// VerifyBackup restores a backup into a temporary directory under tmpParent
// (the system's temporary directory if empty), checks it, and removes it.
// MaybeDecrypt returns a reader for a backup that may be age-encrypted
// (see -backup-encrypt-to): it decrypts with identities (an age identity
// file's contents) if the archive starts with age's header.
func MaybeDecrypt(archive io.Reader, identities []byte) (io.Reader, error) {
	br := bufio.NewReader(archive)
	head, _ := br.Peek(len("age-encryption.org/"))
	if string(head) != "age-encryption.org/" {
		return br, nil
	}
	if len(identities) == 0 {
		return nil, errors.New("this backup is encrypted: give the age identity file with -backup-identity")
	}
	ids, err := age.ParseIdentities(bytes.NewReader(identities))
	if err != nil {
		return nil, fmt.Errorf("backup identity: %w", err)
	}
	r, err := age.Decrypt(br, ids...)
	if err != nil {
		return nil, fmt.Errorf("decrypt backup: %w", err)
	}
	return r, nil
}

func VerifyBackup(archive io.Reader, tmpParent string) (*RestoreInfo, error) {
	dir, err := os.MkdirTemp(tmpParent, "armada-verify-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	return restoreInto(archive, dir)
}

func cleanDirExcept(dir, keep string) error {
	entries, err := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != keep {
			err = errors.Join(err, os.RemoveAll(filepath.Join(dir, e.Name())))
		}
	}
	return err
}

func extract(r io.Reader, path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(f, r); err != nil {
		return err
	}
	return f.Close()
}

// syncTree flushes every file and folder under dir.
func syncTree(dir string) error {
	return filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir():
			return syncDir(p)
		}
		return syncFile(p)
	})
}

func restoreInto(archive io.Reader, dir string) (*RestoreInfo, error) {
	gz, err := gzip.NewReader(archive)
	if err != nil {
		return nil, fmt.Errorf("not a backup archive (.tar.gz): %w", err)
	}
	tr := tar.NewReader(gz)
	seen := map[string]bool{}
	artifacts := map[string]bool{}
	for {
		hd, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the archive is damaged or incomplete: %w", err)
		}
		if hd.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("unexpected entry %q in the archive", hd.Name)
		}
		// Only the files a backup contains, at their own paths.
		name, ok := hd.Name, false
		if containsStr(backupFiles, name) {
			ok = true
		} else if a, found := strings.CutPrefix(name, "artifacts/"); found && artifactName.MatchString(a) {
			ok = true
			artifacts[a] = true
			if err := os.MkdirAll(filepath.Join(dir, "artifacts"), 0o700); err != nil {
				return nil, err
			}
		}
		if !ok || seen[name] {
			return nil, fmt.Errorf("unexpected entry %q in the archive", hd.Name)
		}
		seen[name] = true
		if err := extract(tr, filepath.Join(dir, filepath.FromSlash(name))); err != nil {
			return nil, fmt.Errorf("extracting %s: %w", name, err)
		}
	}
	for _, f := range backupFiles {
		if !seen[f] {
			return nil, fmt.Errorf("the archive has no %s: not a complete Armada backup", f)
		}
	}
	return checkDataDir(dir, artifacts)
}

// checkDataDir checks a restored data directory: keys readable, database
// intact, every release's artifact present.
func checkDataDir(dir string, artifacts map[string]bool) (*RestoreInfo, error) {
	info := &RestoreInfo{Artifacts: len(artifacts)}
	var auditPub ed25519.PublicKey
	for _, k := range []string{"signing.key", "license.key"} {
		b, err := os.ReadFile(filepath.Join(dir, k))
		if err != nil {
			return nil, err
		}
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("%s in the backup is corrupt", k)
		}
		if k == "signing.key" {
			sum := sha256.Sum256(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
			info.SigningKey = hex.EncodeToString(sum[:8])
			auditPub = eventchain.DeriveKey(seed).Public().(ed25519.PublicKey)
		}
	}
	if _, err := loadSecretBox(filepath.Join(dir, "secrets.key")); err != nil {
		return nil, err
	}

	// Opening applies any newer migrations, as a server would on start.
	st, err := store.Open(filepath.Join(dir, "armada.db"))
	if err != nil {
		return nil, fmt.Errorf("the database in the backup doesn't open: %w", err)
	}
	defer st.Close()
	ctx := context.Background()
	db := st.DB()
	var check string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&check); err != nil || check != "ok" {
		return nil, fmt.Errorf("the database in the backup is damaged: %v %s", err, check)
	}
	info.SchemaVersion = st.Migration().To
	for _, c := range []struct {
		dst   *int
		table string
	}{{&info.Devices, "devices"}, {&info.Releases, "releases"}, {&info.Users, "users"}} {
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+c.table).Scan(c.dst); err != nil {
			return nil, err
		}
	}
	if info.ActivityLog, err = st.VerifyEvents(ctx, auditPub); err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT id FROM releases`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var missing []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if !artifacts[id] {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("%d releases have no artifact in the backup (e.g. %s): devices couldn't download them", len(missing), missing[0])
	}
	return info, rows.Err()
}

// String summarises a restore for people.
func (i *RestoreInfo) String() string {
	s := fmt.Sprintf("schema version %d · %d devices · %d releases (%d artifacts) · %d users · signing key %s",
		i.SchemaVersion, i.Devices, i.Releases, i.Artifacts, i.Users, i.SigningKey)
	if c := i.ActivityLog; c != nil {
		if c.Intact {
			s += fmt.Sprintf(" · activity log intact (%d events, head %d %s)", c.Checked, c.HeadID, shortHash(c.HeadHash))
		} else {
			s += " · ACTIVITY LOG CHAIN BROKEN: " + c.Problem
		}
	}
	return s
}
