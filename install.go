package main

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

//go:embed web/index.html
var pageTemplate []byte

//go:embed web/policy.js
var policyScript []byte

//go:embed web/vendor/qr.js
var qrDecoder []byte

// Keep the readable source and the 256 KiB installed page limit. Preserve
// the text inputs, JS template literals, line breaks and both embedded files.
func managedPage() []byte {
	var layout bytes.Buffer
	layout.Grow(len(pageTemplate))
	rest := pageTemplate
	for len(rest) > 0 {
		line, tail, found := bytes.Cut(rest, []byte("\n"))
		if !found || bytes.Contains(line, []byte("<textarea")) || bytes.Contains(line, []byte("<pre")) || bytes.Contains(line, []byte("<script")) {
			break
		}
		layout.Write(bytes.TrimLeft(line, " "))
		layout.WriteByte('\n')
		rest = tail
	}
	// Only the final inline script uses this opening tag. Its simple
	// multiline string convention is checked by TestManagedPageWhitespace.
	start := []byte("\n    <script>\n")
	if head, script, ok := bytes.Cut(rest, start); ok {
		layout.Write(head)
		layout.Write(start)
		literal := false
		for line := range bytes.Lines(script) {
			if !literal {
				line = bytes.TrimLeft(line, " ")
			}
			layout.Write(line)
			if bytes.Count(line, []byte{'`'})%2 != 0 {
				literal = !literal
			}
		}
	} else {
		layout.Write(rest)
	}
	page := bytes.Replace(layout.Bytes(), []byte(` src="policy.js">`), append([]byte(">"), policyScript...), 1)
	return bytes.Replace(page, []byte(` src="vendor/qr.js">`), append([]byte(">"), qrDecoder...), 1)
}

const program = "/jffs/addons/xt12e/xt12e"
const cronJob = "*/2 * * * * " + program + " sync >/dev/null 2>&1"
const owner = "XT12 Enhanced managed v1\n"
const ownHeader = "#!/bin/sh\n# " + owner
const pageTag = "<!-- XT12 Enhanced / managed page v1 -->"

type hook struct{ name, code string }

var hooks = []hook{
	{"services-start", program + " boot >/dev/null 2>&1 &"},
	{"dnsmasq.postconf", program + " postconf \"$1\" >/dev/null 2>&1"},
	{"firewall-start", program + " sync >/dev/null 2>&1 &"},
	{"wan-event", program + " sync >/dev/null 2>&1 &"},
	{"wgclient-start", program + " sync >/dev/null 2>&1 &"},
	{"wgclient-stop", program + " sync >/dev/null 2>&1 &"},
}

// Only for removing the exact earlier, marked block on an owned upgrade.
var retired = hook{"service-event-end", `if [ "$1" = restart ]; then
  case "$2" in
    xt12enh) /jffs/addons/xt12e/xt12e apply >/dev/null 2>&1 & ;;
    xt12check) /jffs/addons/xt12e/xt12e check >/dev/null 2>&1 & ;;
  esac
fi`}

func (s hook) block() string { return "# XT12E begin\n" + s.code + "\n# XT12E end\n" }
func (h Host) updateHook(s hook, remove, check bool) error {
	path := filepath.Join(h.hooks, s.name)
	info, e := os.Lstat(path)
	if os.IsNotExist(e) {
		if remove || check {
			return nil
		}
		return createExclusive(path, []byte(ownHeader+s.block()), 0755)
	}
	if e != nil || !info.Mode().IsRegular() || runtime.GOOS != "windows" && (info.Mode().Perm()&0111 == 0 || info.Mode().Perm()&0022 != 0) {
		return errors.New("unsafe_hook")
	}
	b, e := readLimit(path, 65536)
	if e != nil {
		return e
	}
	raw := string(b)
	if strings.Count(raw, s.block()) == 1 && strings.Count(raw, "# XT12E ") == 2 {
		if !remove || check {
			return nil
		}
		next := strings.Replace(raw, s.block(), "", 1)
		if next == ownHeader {
			return removeDurable(path)
		}
		return atomicWrite(path, []byte(next), info.Mode().Perm())
	}
	if strings.Contains(raw, "# XT12E ") || strings.Contains(raw, program) {
		return errors.New("modified_hook")
	}
	if remove {
		return nil
	}
	if len(raw)+len(s.block()) > 65536 || !strings.HasPrefix(raw, "#!/bin/sh\n") || !strings.HasSuffix(raw, "\n") || strings.Contains(raw, "\r") || strings.Contains(raw, "exit") || strings.Contains(raw, "exec ") || strings.HasSuffix(raw, "\\\n") {
		return errors.New("incompatible_hook")
	}
	if check {
		return nil
	}
	return atomicWrite(path, []byte(raw+s.block()), info.Mode().Perm())
}
func createExclusive(file string, data []byte, mode os.FileMode) error {
	f, e := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if e != nil {
		return e
	}
	if _, e = f.Write(data); e == nil {
		e = f.Sync()
	}
	if err := f.Close(); e == nil {
		e = err
	}
	if e != nil {
		_ = os.Remove(file)
		return e
	}
	return syncParent(file)
}
func (h Host) scheduled() (bool, error) {
	s, e := h.run("cru l", "")
	if e != nil {
		return false, e
	}
	ours := false
	for _, line := range strings.Split(s, "\n") {
		if strings.HasSuffix(line, "#xt12e#") {
			if ours || line != cronJob+" #xt12e#" {
				return false, errors.New("cron_conflict")
			}
			ours = true
		}
	}
	return ours, nil
}
func (h Host) schedule(remove bool) error {
	ours, e := h.scheduled()
	if e != nil || ours == !remove {
		return e
	}
	if remove {
		_, e = h.run("cru d xt12e", "")
	} else {
		_, e = h.run("cru a xt12e", "")
	}
	if e != nil {
		return e
	}
	ours, e = h.scheduled()
	if e != nil || ours == remove {
		return errors.New("cron_readback")
	}
	return nil
}
func (h Host) slot(remove, check bool) (string, error) {
	free, found := "", ""
	for i := 1; i <= 20; i++ {
		name := fmt.Sprintf("user%d.asp", i)
		path := filepath.Join(h.web, name)
		info, e := os.Lstat(path)
		if os.IsNotExist(e) {
			if free == "" {
				free = name
			}
			continue
		}
		if e != nil || !info.Mode().IsRegular() {
			continue
		}
		b, e := readLimit(path, 256*1024)
		if e == nil && bytes.HasPrefix(b, []byte("<!doctype html>\n"+pageTag+"\n")) {
			if found != "" {
				return "", errors.New("duplicate_slot")
			}
			found = name
		}
	}
	if remove {
		if found == "" {
			return "", nil
		}
		return "", os.Remove(filepath.Join(h.web, found))
	}
	if found != "" {
		if check {
			return found, nil
		}
		path := filepath.Join(h.web, found)
		cur, e := readLimit(path, 256*1024)
		page := managedPage()
		if e != nil || bytes.Equal(cur, page) {
			return found, e
		}
		return found, atomicWrite(path, page, 0644)
	}
	if free == "" {
		return "", errors.New("web_slots")
	}
	if check {
		return free, nil
	}
	return free, createExclusive(filepath.Join(h.web, free), managedPage(), 0644)
}

func menuPage(raw, name string) (string, error) {
	const anchor = `{url: "Tools_OtherSettings.asp"`
	if strings.Count(raw, anchor) != 1 || strings.Contains(raw, "XT12 Enhanced") {
		return "", errors.New("menu_conflict")
	}
	pos := strings.Index(raw, anchor)
	return raw[:pos] + `{url: "` + name + `", tabName: "XT12 Enhanced"},` + "\n" + raw[pos:], nil
}
func (h Host) bindMenu(slot string, remove, check bool) error {
	// Use a private bind mount. Never change another addon's menu file.
	menu := filepath.Join(filepath.Dir(h.web), "require", "modules", "menuTree.js")
	src := filepath.Join(h.ram, "menu.js")
	b, e := os.Stat(src)
	if remove && os.IsNotExist(e) {
		return nil
	}
	a, e := os.Stat(menu)
	if e != nil {
		return e
	}
	bound := b != nil && os.SameFile(a, b)
	if remove {
		if bound {
			_, e = h.run("umount "+menu, "")
			return e
		}
		return nil
	}
	if bound {
		x, e := readLimit(src, 512*1024)
		if e == nil && bytes.Contains(x, []byte(`"`+slot+`", tabName: "XT12 Enhanced"`)) {
			return nil
		}
		return errors.New("menu_changed")
	}
	if _, e = os.Lstat(filepath.Join(filepath.Dir(h.ram), "menuTree.js")); !os.IsNotExist(e) {
		return errors.New("menu_busy")
	}
	mounts, e := h.run("cat /proc/self/mountinfo", "")
	if e != nil || strings.Contains(mounts, " "+menu+" ") {
		return errors.New("menu_busy")
	}
	raw, e := readLimit(menu, 512*1024)
	if e != nil {
		return e
	}
	text, e := menuPage(string(raw), slot)
	if e != nil || check {
		return e
	}
	if e = atomicWrite(src, []byte(text), 0644); e != nil {
		return e
	}
	_, e = h.run("mount -o bind "+src+" "+menu, "")
	return e
}

func (h Host) owned() bool {
	i, e := os.Lstat(h.home)
	if e != nil || !i.IsDir() || (runtime.GOOS != "windows" && i.Mode().Perm()&0077 != 0) {
		return false
	}
	b, e := readLimit(filepath.Join(h.home, "owner"), 128)
	return e == nil && string(b) == owner
}

// The lease survives individual CLI processes, never a reboot. Only the
// local administrator can start it. Neither web calls nor sync renew it.
const leaseSeconds = 120

func (h Host) webWriter() bool {
	now, e := uptime()
	if e != nil {
		return false
	}
	b, e := readLimit(filepath.Join(h.ram, "write-lease"), 128)
	if e != nil {
		return false
	}
	start, e := strconv.ParseInt(string(b), 10, 64)
	return e == nil && start >= 0 && start <= now && now-start < leaseSeconds
}

func (h Host) webMode(write bool) error {
	if !write {
		return deleteKnown(h.ram, "write-lease", "api-lab")
	}
	now, err := uptime()
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(h.ram, "write-lease"), []byte(strconv.FormatInt(now, 10)), 0600)
}

// Called with the router lock. A failed check must not leave a grant
// behind, even if an atomic rename succeeded before a directory sync error.
func (h Host) setAccess(write bool) (err error) {
	if write {
		defer func() {
			if err != nil {
				err = errors.Join(err, h.webMode(false))
			}
		}()
		if _, e := os.Lstat(filepath.Join(h.home, "disabled")); !os.IsNotExist(e) {
			return errors.New("disabled")
		}
	}
	if err = h.webMode(write); err != nil {
		return err
	}
	if err = h.compatible(); err != nil {
		return err
	}
	if err = h.apply("check"); err != nil {
		return err
	}
	if write && !h.status().Verified {
		return errors.New("unverified")
	}
	return nil
}

func menuOptional(err error) error {
	if err != nil && err.Error() == "menu_busy" {
		fmt.Println("Shared menu busy. Use the allocated page directly.")
		return nil
	}
	return err
}

// An interrupted deployment can be retried from the same package. Preserve the
// old executable until preflight and hook installation have both succeeded.
func (h Host) deploy(binary []byte) error {
	_, e := os.Lstat(h.home)
	fresh := os.IsNotExist(e)
	var prior []byte
	target := filepath.Join(h.home, "xt12e")
	if h.owned() {
		prior, e = readLimit(target, 12<<20)
		if e != nil && !os.IsNotExist(e) {
			return e
		}
		if p, err := h.stored("rules.json"); err == nil {
			// A new Core must not reinterpret a live predecessor's journal,
			// marks or set headers. Quiesce with the installed version first.
			if !bytes.Equal(binary, prior) {
				marker, e := readLimit(filepath.Join(h.home, "disabled"), 128)
				if len(p.Matches) > 0 && (e != nil || string(marker) != owner) {
					return errors.New("disable_before_upgrade")
				}
				if _, e = h.verify(Policy{}, Links{}); e != nil {
					return e
				}
			}
			if _, e = h.inspect(p, h.links()); e != nil {
				return e
			}
		} else if !os.IsNotExist(err) {
			return errors.New("stored_config")
		}
	}
	if e = h.install(binary); e == nil {
		e = h.boot()
		// Until the new version has booted, the old executable must
		// retain its exact event hook. A failed cleanup is retryable.
		if e == nil && !fresh {
			return h.updateHook(retired, true, false)
		}
		if e != nil && !fresh && len(prior) > 0 && !bytes.Equal(prior, binary) {
			// Return to the exact binary observed during preflight. Do not
			// execute a potentially stale previous.bin from storage.
			if err := atomicWrite(target, prior, 0700); err != nil {
				return errors.Join(e, errors.New("binary_restore_failed"))
			}
			return errors.Join(e, h.clearStatus(), errors.New("binary_restored_boot_required"))
		}
	}
	if e != nil && fresh && h.owned() {
		return errors.Join(e, h.uninstall())
	}
	return e
}

func (h Host) install(binary []byte) error {
	if _, err := os.Lstat(h.home); os.IsNotExist(err) {
		n := Network{run: h.run}
		if e := n.inactive(); e != nil {
			return e
		}
	}
	if h.owned() {
		if _, e := os.Lstat(filepath.Join(h.home, "web-write")); !os.IsNotExist(e) {
			return errors.New("retire_web_write")
		}
		if err := h.updateHook(retired, true, true); err != nil {
			return err
		}
	}
	if !bytes.HasPrefix(pageTemplate, []byte("<!doctype html>\n"+pageTag+"\n")) ||
		bytes.Count(pageTemplate, []byte(` src="policy.js">`)) != 1 ||
		bytes.Count(pageTemplate, []byte(` src="vendor/qr.js">`)) != 1 || len(managedPage()) > 256*1024 {
		return errors.New("page_identity")
	}
	if !h.statusSafe() {
		return errors.New("status_conflict")
	}
	if _, e := h.scheduled(); e != nil {
		return e
	}
	slot, e := h.slot(false, true)
	if e != nil {
		return e
	}
	if e = menuOptional(h.bindMenu(slot, false, true)); e != nil {
		return e
	}
	for _, s := range hooks {
		if e := h.updateHook(s, false, true); e != nil {
			return e
		}
	}
	info, e := os.Lstat(h.home)
	if os.IsNotExist(e) {
		if e = os.Mkdir(h.home, 0700); e != nil {
			return e
		}
		if e = createExclusive(filepath.Join(h.home, "owner"), []byte(owner), 0600); e != nil {
			return e
		}
	} else if e != nil || !info.IsDir() || !h.owned() {
		return errors.New("directory_conflict")
	}
	file := filepath.Join(h.home, "rules.json")
	if _, e = os.Lstat(file); os.IsNotExist(e) {
		for _, previous := range []string{"xt12e", "previous.json", "previous.bin"} {
			if _, err := os.Lstat(filepath.Join(h.home, previous)); !os.IsNotExist(err) {
				return errors.New("stored_config")
			}
		}
		if e = createExclusive(file, []byte(emptyJSON), 0600); e != nil {
			return e
		}
	}
	if _, e = h.stored("rules.json"); e != nil {
		return errors.New("stored_config")
	}
	bin := filepath.Join(h.home, "xt12e")
	old, e := readLimit(bin, 12<<20)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if !bytes.Equal(binary, old) {
		if e = h.clearStatus(); e != nil {
			return e
		}
		if e = h.webMode(false); e != nil {
			return e
		}
	}
	for _, s := range hooks {
		if e = h.updateHook(s, false, false); e != nil {
			return e
		}
	}
	if !bytes.Equal(binary, old) {
		if len(old) > 0 {
			if e = atomicWrite(filepath.Join(h.home, "previous.bin"), old, 0700); e != nil {
				return e
			}
		}
		if e = atomicWrite(bin, binary, 0700); e != nil {
			return e
		}
	}
	return nil
}
func (h Host) boot() error {
	cronErr := h.schedule(false)
	applyErr := h.apply("sync")
	// Expose the diagnostic status even when a boot-time sync failed.
	slot, e := h.slot(false, false)
	if e == nil {
		e = menuOptional(h.bindMenu(slot, false, false))
	}
	if e == nil {
		fmt.Println("XT12 Enhanced /" + slot)
	}
	return errors.Join(cronErr, applyErr, e)
}
func deleteKnown(root string, files ...string) error {
	for _, file := range files {
		if err := removeDurable(filepath.Join(root, file)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
func (h Host) uninstall() error {
	for _, s := range hooks {
		if e := h.updateHook(s, true, true); e != nil {
			return e
		}
	}
	if e := h.removePolicy(); e != nil {
		return e
	}
	if e := h.schedule(true); e != nil {
		return e
	}
	if e := h.bindMenu("", true, false); e != nil {
		return e
	}
	if _, e := h.slot(true, false); e != nil {
		return e
	}
	if h.statusSafe() {
		if e := deleteKnown(h.web, stateName); e != nil {
			return e
		}
	}
	if e := h.webMode(false); e != nil {
		return e
	}
	for _, s := range hooks {
		if e := h.updateHook(s, true, false); e != nil {
			return e
		}
	}
	if e := deleteKnown(h.ram, monitorFile, stateName, recallFile, gateDiagnostic, "pending", "menu.js", "owners", "domains"); e != nil {
		return e
	}
	if e := deleteKnown(h.home, "disabled", "previous.bin", "previous.json", "rules.json", "xt12e", "owner"); e != nil {
		return e
	}
	return removeDurable(h.home)
}
