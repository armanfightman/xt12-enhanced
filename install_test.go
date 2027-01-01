package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type installer struct {
	*lab
	cron   string
	noCron bool
}

func installerLab(t *testing.T) *installer {
	t.Helper()
	l := &installer{lab: fixture(t)}
	l.home = filepath.Join(t.TempDir(), "xt12e")
	l.custom = filepath.Join(filepath.Dir(l.home), "settings")
	l.web = filepath.Join(t.TempDir(), "user")
	l.ram = filepath.Join(t.TempDir(), "xt12e")
	dir := filepath.Join(filepath.Dir(l.web), "require", "modules")
	for _, path := range []string{l.web, l.ram, dir} {
		if e := os.MkdirAll(path, 0700); e != nil {
			t.Fatal(e)
		}
	}
	writeFixture(t, filepath.Join(dir, "menuTree.js"), `[{url: "Tools_OtherSettings.asp", tabName: "Tweaks"}]`)
	l.run = func(s, b string) (string, error) {
		switch s {
		case "cru l":
			return l.cron, nil
		case "cru a xt12e":
			if !l.noCron {
				l.cron = cronJob + " #xt12e#"
			}
			return "", nil
		case "cru d xt12e":
			l.cron = ""
			return "", nil
		case "cat /proc/self/mountinfo":
			return "", nil
		}
		if strings.HasPrefix(s, "mount -o bind ") {
			return "", nil
		}
		return l.execute(s, b)
	}
	return l
}
func TestInstallUpgradeRemove(t *testing.T) {
	l := installerLab(t)
	stock := filepath.Join(l.hooks, "services-start")
	orig := "#!/bin/sh\necho kept\n"
	if e := os.WriteFile(stock, []byte(orig), 0755); e != nil {
		t.Fatal(e)
	}
	writeFixture(t, filepath.Join(l.web, "user1.asp"), "another add-on")
	for _, binary := range []string{"v1", "v1", "v2", "v2"} {
		if e := l.install([]byte(binary)); e != nil {
			t.Fatal(e)
		}
		if err := l.webMode(true); err != nil {
			t.Fatal(err)
		}
		if e := l.boot(); e != nil {
			t.Fatal(e)
		}
		if slot, e := l.slot(false, true); e != nil || slot != "user2.asp" {
			t.Fatal(slot, e)
		}
		if len(l.cron) == 0 {
			t.Fatal("not scheduled")
		}
		b, _ := os.ReadFile(stock)
		if string(b) != orig+hooks[0].block() {
			t.Fatal("duplicate hook")
		}
	}
	if b, _ := os.ReadFile(filepath.Join(l.home, "previous.bin")); string(b) != "v1" {
		t.Fatal("backup")
	}
	if e := l.send("save", sample); e != nil {
		t.Fatal(e)
	}
	count := l.k.writes
	if e := l.apply("check"); e != nil || l.k.writes != count {
		t.Fatal("check mutated network", e)
	}
	if e := l.apply("sync"); e != nil || l.k.writes != count {
		t.Fatal("unexpected network change", e)
	}
	l.nvram["jffs2_scripts"] = "0"
	if e := l.checkHost(true); e != nil {
		t.Fatal(e)
	}
	writeFixture(t, filepath.Join(l.home, "rules.json"), "invalid")
	if e := l.uninstall(); e != nil {
		t.Fatal(e)
	}
	if l.cron != "" || len(l.k.rules) != 0 || len(l.k.sets) != 1 {
		t.Fatal("residue")
	}
	for _, p := range []string{l.home, l.custom, filepath.Join(l.web, "user2.asp"), filepath.Join(l.web, stateName), filepath.Join(l.hooks, "firewall-start")} {
		if _, e := os.Stat(p); !os.IsNotExist(e) {
			t.Fatal("left over", p)
		}
	}
	if b, _ := os.ReadFile(stock); string(b) != orig {
		t.Fatal("foreign hook changed")
	}
	if b, _ := os.ReadFile(filepath.Join(l.web, "user1.asp")); string(b) != "another add-on" {
		t.Fatal("foreign slot changed")
	}
}
func TestInstallPreflight(t *testing.T) {
	for _, conflict := range []string{"cron", "slot", "hook", "status", "limit"} {
		l := installerLab(t)
		switch conflict {
		case "cron":
			l.cron = "another #xt12e#"
		case "slot":
			for i := 0; i < 20; i++ {
				slot, e := l.slot(false, true)
				if e != nil {
					t.Fatal(e)
				}
				writeFixture(t, filepath.Join(l.web, slot), "taken")
			}
		case "hook":
			writeFixture(t, filepath.Join(l.hooks, "wgclient-stop"), "#!/bin/sh\nexit 0\n")
		case "status":
			writeFixture(t, filepath.Join(l.web, stateName), "foreign data")
		case "limit":
			writeFixture(t, filepath.Join(l.hooks, "services-start"), "#!/bin/sh\n"+strings.Repeat("a", 65524)+"\n")
		}
		if e := l.install([]byte("binary")); e == nil {
			t.Fatal(conflict)
		}
		if _, e := os.Stat(l.home); !os.IsNotExist(e) {
			t.Fatal("partial install", conflict)
		}
	}
}
func TestCronAndSharedOwnership(t *testing.T) {
	l := installerLab(t)
	l.noCron = true
	if l.schedule(false) == nil {
		t.Fatal("cru returned 0 but did not install")
	}
	if l.deploy([]byte("binary")) == nil || l.owned() {
		t.Fatal("failed install not unwound")
	}
	if _, e := os.Stat(filepath.Join(l.hooks, "services-start")); !os.IsNotExist(e) {
		t.Fatal("hook left over")
	}
	l.noCron = false
	if e := l.install([]byte("binary")); e != nil {
		t.Fatal(e)
	}
	if e := l.boot(); e != nil {
		t.Fatal(e)
	}
	foreign := filepath.Join(l.web, stateName)
	writeFixture(t, foreign, "foreign")
	writeFixture(t, l.custom, "xt12e_owner v1\nother keep\n")
	if l.apply("sync") == nil {
		t.Fatal("overwriting status")
	}
	if e := l.uninstall(); e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{foreign, l.custom} {
		if _, e := os.Stat(p); e != nil {
			t.Fatal("foreign deleted")
		}
	}
}
func TestSDN(t *testing.T) {
	i := Inventory{}
	if i.checkRules("20: from all lookup 8437", Owners{}, true) != nil || !i.sdn {
		t.Fatal("Merlin table")
	}
	if !localTable("192.168.10.0/24 dev br1 proto kernel scope link") || localTable("default dev eth0") || localTable("192.0.0.0/8 dev br1") || localTable("8.8.8.0/24 dev wan") {
		t.Fatal("SDN")
	}
	if i.checkRules("500: from 192.168.10.0/24 lookup wgc2", Owners{}, true) == nil {
		t.Fatal("source intersection")
	}
}
func TestMissingConfigOnUpgrade(t *testing.T) {
	l := installerLab(t)
	if e := l.deploy([]byte("v1")); e != nil {
		t.Fatal(e)
	}
	if e := l.applyInput("import-lab", []byte(sample)); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(l.home, "rules.json")
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	count := l.k.writes
	if e := l.deploy([]byte("v2")); e == nil || e.Error() != "stored_config" {
		t.Fatal("lost rules silently", e)
	}
	if b, e := os.ReadFile(filepath.Join(l.home, "xt12e")); e != nil || string(b) != "v1" || count != l.k.writes {
		t.Fatal("changed live deployment")
	}
	if _, e := os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("missing policy replaced")
	}
}
