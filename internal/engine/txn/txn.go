// Package txn stores the durable transaction journal.
package txn

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

const (
	Planned              = "planned"
	Prepared             = "prepared"
	Applying             = "applying"
	Verifying            = "verifying"
	AwaitingConfirmation = "awaiting_confirmation"
	Committed            = "committed"
	RollingBack          = "rolling_back"
	RolledBack           = "rolled_back"
	RecoveryRequired     = "recovery_required"
	Failed               = "failed"
)

// Record is the crash-recovery journal for one transaction.
type Record struct {
	ID            string            `json:"id"`
	Status        string            `json:"status"`
	PlanID        string            `json:"plan_id"`
	ActionHash    string            `json:"action_hash"`
	Fingerprint   string            `json:"host_fingerprint"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
	Error         string            `json:"error,omitempty"`
	BackupPath    string            `json:"backup_path,omitempty"`
	ManagedPath   string            `json:"managed_path,omitempty"`
	Existed       bool              `json:"existed"`
	BeforeSHA256  string            `json:"before_sha256,omitempty"`
	AfterSHA256   string            `json:"after_sha256,omitempty"`
	Mode          uint32            `json:"mode,omitempty"`
	UID           int               `json:"uid"`
	GID           int               `json:"gid"`
	RuntimeBefore map[string]string `json:"runtime_before,omitempty"`
}

// Store is rooted at a private directory.
type Store struct {
	Dir string
}

func (s Store) root() string { return s.Dir }

// Open prepares the state directory. It does not change transaction status.
// Callers must hold Lock before Reconcile so a second process cannot mark a
// live transaction as recovery_required.
func (s Store) Open() error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(s.Dir, 0o700)
}

// Reconcile marks crashed in-progress transactions. It does not replay them.
func (s Store) Reconcile() error {
	entries, err := os.ReadDir(filepath.Join(s.Dir, "transactions"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		rec, err := s.Load(e.Name())
		if err != nil {
			continue
		}
		switch rec.Status {
		case Applying, Verifying, RollingBack, Prepared:
			rec.Status = RecoveryRequired
			rec.Error = "transaction was interrupted; automatic replay was not attempted"
			if err := s.Save(rec); err != nil {
				return err
			}
		}
	}
	return nil
}

// Lock is host-wide and non-blocking.
func (s Store) Lock() (func(), error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(s.Dir, "host.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		_ = f.Close()
	}, nil
}

func (s Store) dir(id string) string {
	return filepath.Join(s.Dir, "transactions", id)
}

// Save writes the journal atomically.
func (s Store) Save(rec Record) error {
	if !ValidID(rec.ID) {
		return errors.New("transaction id is not a 16-character hex value")
	}
	dir := s.dir(rec.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	rec.UpdatedAt = time.Now().UTC()
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := filepath.Join(dir, "transaction.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "transaction.json"))
}

// Load reads one journal.
func (s Store) Load(id string) (Record, error) {
	if !ValidID(id) {
		return Record{}, errors.New("transaction id is not a 16-character hex value")
	}
	b, err := os.ReadFile(filepath.Join(s.dir(id), "transaction.json"))
	if err != nil {
		return Record{}, err
	}
	var rec Record
	if err := json.Unmarshal(b, &rec); err != nil {
		return Record{}, err
	}
	return rec, nil
}

// List returns every journal.
func (s Store) List() ([]Record, error) {
	entries, err := os.ReadDir(filepath.Join(s.Dir, "transactions"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []Record
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		rec, err := s.Load(e.Name())
		if err != nil {
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}

// ValidID accepts only the ids NewID creates.
func ValidID(id string) bool {
	if len(id) != 16 {
		return false
	}
	for _, c := range id {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		default:
			return false
		}
	}
	return true
}

// BackupFile is the only backup path used for a transaction.
// Journal strings are not trusted for this path.
func (s Store) BackupFile(id string) (string, error) {
	if !ValidID(id) {
		return "", errors.New("transaction id is not a 16-character hex value")
	}
	return filepath.Join(s.Dir, "transactions", id, "backup.bin"), nil
}

// NewID returns a random transaction id.
func NewID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
