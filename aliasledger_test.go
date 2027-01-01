//go:build !linux || !arm64 || dnsproof

package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

var (
	errAliasLedger    = errors.New("alias_ledger")
	errAliasExhausted = errors.New("alias_exhausted")
	aliasCopies       = [...]string{"ceiling", "mirror"}
)

// One private directory per pool, independent of policy revisions. Both
// copies must agree. Neither checksums nor two copies detect a coherent
// rollback of the whole volume. Never initialize on a failed open.
type aliasLedger struct {
	mu              sync.Mutex
	dir             *os.File
	release         func() error
	write           func(string, []byte, os.FileMode) error
	capacity, batch int
	used, ceiling   int
	failed          bool
}

func aliasRecord(ceiling, capacity, batch int) []byte {
	s := fmt.Sprintf("XT12E-alias-v1 %d %d %d", ceiling, capacity, batch)
	return fmt.Appendf(nil, "%s %x\n", s, sha256.Sum256([]byte(s)))
}

func initAliasLedger(dir string, capacity, batch int) error {
	if batch < 1 || batch > capacity {
		return errAliasLedger
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	if err := syncParent(dir); err != nil {
		return err
	}
	l, err := lockAliasLedger(dir, capacity, batch)
	if err != nil {
		return err
	}
	data := aliasRecord(0, capacity, batch)
	for _, name := range aliasCopies {
		if err := createExclusive(filepath.Join(dir, name), data, 0600); err != nil {
			return errors.Join(err, l.close())
		}
	}
	return l.close()
}

// Host tests use an exclusive marker. A crashed host test leaves it busy.
// The ARM64 guest holds a kernel lock on the directory for its lifetime.
var holdAliasWriter = func(dir *os.File) (func() error, error) {
	marker := filepath.Join(dir.Name(), ".writer")
	if err := os.Mkdir(marker, 0700); err != nil {
		return nil, err
	}
	return func() error { return errors.Join(os.Remove(marker), dir.Close()) }, nil
}

func lockAliasLedger(dir string, capacity, batch int) (*aliasLedger, error) {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || batch < 1 || batch > capacity ||
		runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, errAliasLedger
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	release, err := holdAliasWriter(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return &aliasLedger{dir: f, release: release, write: atomicWrite, capacity: capacity, batch: batch}, nil
}

func openAliasLedger(dir string, capacity, batch int) (*aliasLedger, error) {
	l, err := lockAliasLedger(dir, capacity, batch)
	if err != nil {
		return nil, err
	}
	data, err := readLimit(filepath.Join(dir, aliasCopies[0]), 160)
	if _, scan := fmt.Sscanf(string(data), "XT12E-alias-v1 %d", &l.ceiling); err != nil || scan != nil ||
		l.ceiling < 0 || l.ceiling > capacity || l.ceiling != capacity && l.ceiling%batch != 0 || !l.intact() {
		l.close()
		return nil, errAliasLedger
	}
	l.used = l.ceiling // Every restart burns the unused tail of the reservation.
	return l, nil
}

func (l *aliasLedger) intact() bool {
	held, e := l.dir.Stat()
	current, err := os.Lstat(l.dir.Name())
	if e != nil || err != nil || !os.SameFile(held, current) {
		return false
	}
	want := aliasRecord(l.ceiling, l.capacity, l.batch)
	for _, name := range aliasCopies {
		data, err := readLimit(filepath.Join(l.dir.Name(), name), len(want))
		if err != nil || !bytes.Equal(data, want) {
			return false
		}
	}
	return true
}

func (l *aliasLedger) next() (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.release == nil || l.failed || !l.intact() {
		l.failed = true
		return 0, errAliasLedger
	}
	if l.used == l.capacity {
		return 0, errAliasExhausted
	}
	if l.used == l.ceiling {
		// Stop on *any* failure, even a directory sync error after rename.
		// Publish only after both durable writes and a successful readback.
		l.failed = true
		l.ceiling += min(l.batch, l.capacity-l.ceiling)
		data := aliasRecord(l.ceiling, l.capacity, l.batch)
		for _, name := range aliasCopies {
			if err := l.write(filepath.Join(l.dir.Name(), name), data, 0600); err != nil {
				return 0, err
			}
		}
		if !l.intact() {
			return 0, errAliasLedger
		}
		l.failed = false
	}
	l.used++
	return l.used, nil
}

func (l *aliasLedger) close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.release == nil {
		return nil
	}
	release := l.release
	l.release = nil
	return release()
}

func testAliasLedger(t *testing.T, dir string) *aliasLedger {
	t.Helper()
	l, err := openAliasLedger(dir, 8, 3)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := l.close(); err != nil {
			t.Error(err)
		}
	})
	return l
}

func TestAliasLedgerRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pool")
	if _, err := openAliasLedger(dir, 8, 3); err == nil {
		t.Fatal("implicit initialization")
	}
	if err := initAliasLedger(dir, 8, 3); err != nil {
		t.Fatal(err)
	}
	for _, cfg := range [][2]int{{8, 0}, {8, 9}, {7, 3}, {8, 2}} {
		if _, err := openAliasLedger(dir, cfg[0], cfg[1]); err == nil {
			t.Fatal("accepted different pool parameters")
		}
	}
	l := testAliasLedger(t, dir)
	if _, err := openAliasLedger(dir, 8, 3); err == nil || initAliasLedger(dir, 8, 3) == nil {
		t.Fatal("concurrent writer or reset")
	}
	writes := 0
	l.write = func(path string, b []byte, mode os.FileMode) error {
		writes++
		return atomicWrite(path, b, mode)
	}
	for want := 1; want <= 2; want++ {
		if n, err := l.next(); n != want || err != nil || writes != 2 {
			t.Fatalf("got %d, %d writes, %v", n, writes, err)
		}
	}
	if err := l.close(); err != nil {
		t.Fatal(err)
	}
	if n, err := l.next(); n != 0 || err == nil {
		t.Fatal("closed writer issued")
	}
	l = testAliasLedger(t, dir)
	for want := 4; want <= 8; want++ {
		if n, err := l.next(); n != want || err != nil {
			t.Fatalf("want %d got %d, %v", want, n, err)
		}
	}
	for i := range 2 {
		if i == 1 {
			l = testAliasLedger(t, dir)
		}
		if n, err := l.next(); n != 0 || err != errAliasExhausted {
			t.Fatal("wrapped counter")
		}
		if err := l.close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAliasLedgerInterruptedReservation(t *testing.T) {
	// No rename, one rename, or both renames followed by a sync error.
	for _, trial := range []struct{ committed, want int }{{0, 1}, {1, 0}, {2, 4}} {
		dir := filepath.Join(t.TempDir(), "pool")
		if err := initAliasLedger(dir, 8, 3); err != nil {
			t.Fatal(err)
		}
		l := testAliasLedger(t, dir)
		writes := 0
		l.write = func(path string, b []byte, mode os.FileMode) error {
			if trial.committed == 0 {
				return os.ErrPermission
			}
			if err := atomicWrite(path, b, mode); err != nil {
				t.Fatal(err)
			}
			writes++
			if writes == trial.committed {
				return errDurability
			}
			return nil
		}
		for range 2 {
			if n, err := l.next(); n != 0 || err == nil || writes != trial.committed {
				t.Fatal("issued or retried after uncertain write")
			}
		}
		if err := l.close(); err != nil {
			t.Fatal(err)
		}
		if trial.want == 0 {
			if _, err := openAliasLedger(dir, 8, 3); err == nil {
				t.Fatal("accepted torn pair")
			}
		} else if n, err := testAliasLedger(t, dir).next(); err != nil || n != trial.want {
			t.Fatalf("restart after %d renames got %d, %v", trial.committed, n, err)
		}
	}
}

func TestAliasLedgerDamage(t *testing.T) {
	valid := aliasRecord(3, 8, 3)
	short := valid[:len(valid)-1]
	checksum := bytes.Clone(valid)
	checksum[len(checksum)-2] ^= 1
	for _, trial := range []struct {
		name          string
		first, second []byte
	}{
		{"missing", valid, nil},
		{"old", valid, aliasRecord(0, 8, 3)},
		{"short", short, short},
		{"checksum", checksum, checksum},
		{"unaligned", aliasRecord(2, 8, 3), aliasRecord(2, 8, 3)},
		{"overfull", aliasRecord(9, 8, 3), aliasRecord(9, 8, 3)},
	} {
		t.Run(trial.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "pool")
			if err := initAliasLedger(dir, 8, 3); err != nil {
				t.Fatal(err)
			}
			l := testAliasLedger(t, dir)
			if n, err := l.next(); n != 1 || err != nil {
				t.Fatal("first issue failed")
			}
			for i, data := range [][]byte{trial.first, trial.second} {
				path := filepath.Join(dir, aliasCopies[i])
				if data != nil {
					writeFixture(t, path, string(data))
				} else if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
			if n, err := l.next(); n != 0 || err == nil {
				t.Fatal("issued from damaged reservation")
			}
			if err := l.close(); err != nil {
				t.Fatal(err)
			}
			if _, err := openAliasLedger(dir, 8, 3); err == nil || initAliasLedger(dir, 8, 3) == nil {
				t.Fatal("accepted damaged state or reset")
			}
		})
	}
}

func TestAliasLedgerConcurrent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pool")
	if err := initAliasLedger(dir, 8, 3); err != nil {
		t.Fatal(err)
	}
	l := testAliasLedger(t, dir)
	results := make(chan int, 8)
	for range cap(results) {
		go func() {
			n, err := l.next()
			if err != nil {
				t.Error(err)
			}
			results <- n
		}()
	}
	seen := map[int]bool{}
	for range cap(results) {
		if n := <-results; n < 1 || n > 8 || seen[n] {
			t.Errorf("unexpected number %d", n)
		} else {
			seen[n] = true
		}
	}
}
