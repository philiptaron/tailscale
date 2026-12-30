// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// hostCommands are the paths of programs that tests use on a private host, by
// name. onPrivateHost sets it.
var hostCommands = map[string]string{}

// onPrivateHost reports whether the test runs as root on what looks like a host
// of its own. That has its own network stack and empty /etc, /run and /var/lib,
// and is otherwise read-only. If not, it runs the calling test again on one and
// returns false.
//
// It needs no privileges, only a kernel that lets anyone make namespaces.
func onPrivateHost(t *testing.T) bool {
	t.Helper()
	const env = "TS_TEST_ON_PRIVATE_HOST"
	if os.Getenv(env) != t.Name() {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(exe, "-test.run=^"+t.Name()+"$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), env+"="+t.Name())
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Pdeathsig:   syscall.SIGKILL,
			Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNET | unix.CLONE_NEWNS,
			UidMappings: []syscall.SysProcIDMap{{HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{HostID: os.Getgid(), Size: 1}},
		}
		out, err := cmd.CombinedOutput()
		if len(out) == 0 && err != nil {
			t.Skipf("can't make namespaces here: %v", err)
		}
		t.Logf("on a private host:\n%s", out)
		if err != nil {
			t.Error(err)
		}
		return false
	}

	// Find the commands first. They may be reached through /run.
	for name, places := range map[string][]string{
		"ip":          {"ip"},
		"getent":      {"getent"},
		"dbus-daemon": {"dbus-daemon"},
		"systemd-resolved": {
			os.Getenv("TS_TEST_SYSTEMD_RESOLVED"), // to test another version
			"/usr/lib/systemd/systemd-resolved",
			"/lib/systemd/systemd-resolved",
			"/run/current-system/systemd/lib/systemd/systemd-resolved", // NixOS
		},
	} {
		for _, place := range places {
			path, err := exec.LookPath(place)
			if err != nil {
				continue
			}
			if hostCommands[name], err = filepath.EvalSymlinks(path); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if hostCommands["ip"] == "" {
		t.Skip("needs the ip command")
	}
	// The real host may run Tailscale too, and the test may run as its root.
	if err := unix.MountSetattr(unix.AT_FDCWD, "/", unix.AT_RECURSIVE, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY}); err != nil {
		t.Skipf("can't make the filesystem read-only here: %v", err)
	}
	for _, m := range []struct{ fs, dir, data string }{
		{"tmpfs", "/etc", "mode=0755"},
		{"tmpfs", "/run", "mode=0755"},
		{"tmpfs", "/var/lib", "mode=0755"},
		{"sysfs", "/sys", ""}, // which lists the interfaces
	} {
		err := unix.Mount(m.fs, m.dir, m.fs, unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, m.data)
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			t.Skipf("can't mount %s here: %v", m.dir, err)
		}
		if err != nil {
			t.Fatalf("mounting %s: %v", m.dir, err)
		}
	}
	// tailscaled opens the TPM if there is one.
	tpms, err := filepath.Glob("/dev/tpm*")
	if err != nil {
		t.Fatal(err)
	}
	for _, tpm := range tpms {
		if err := unix.Mount("/dev/null", tpm, "", unix.MS_BIND, ""); err != nil {
			t.Skipf("can't hide %s here: %v", tpm, err)
		}
	}
	// The kernel's network settings are those of the private host.
	const settings = "/proc/sys/net"
	if err := unix.Mount(settings, settings, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	if err := unix.MountSetattr(unix.AT_FDCWD, settings, 0, &unix.MountAttr{Attr_clr: unix.MOUNT_ATTR_RDONLY}); err != nil {
		t.Fatal(err)
	}
	ip(t, "link set lo up")
	return true
}

// sysctl changes a setting of the kernel's network stack.
func sysctl(t *testing.T, name, value string) {
	t.Helper()
	if err := os.WriteFile("/proc/sys/net/"+name, []byte(value), 0); err != nil {
		t.Fatal(err)
	}
}

// otherHost is another host on a private host's network.
type otherHost struct {
	t     *testing.T
	netns string // path that ip accepts as the name of a network namespace
}

func newOtherHost(t *testing.T) *otherHost {
	t.Helper()
	h := &otherHost{t: t}
	onOwnThread(t, func() {
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open("/proc/thread-self/ns/net")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		h.netns = fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), f.Fd())
		ip(t, "link set lo up")
	})
	return h
}

// do runs f on that host. Files and sockets that f opens stay on it.
func (h *otherHost) do(f func()) {
	h.t.Helper()
	onOwnThread(h.t, func() {
		fd, err := unix.Open(h.netns, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			h.t.Fatal(err)
		}
		defer unix.Close(fd)
		if err := unix.Setns(fd, unix.CLONE_NEWNET); err != nil {
			h.t.Fatal(err)
		}
		// Making a TUN device looks at what is in /sys. And tailscaled can
		// change the DNS settings in /etc.
		if err := errors.Join(
			unix.Unshare(unix.CLONE_NEWNS),
			unix.Mount("sysfs", "/sys", "sysfs", 0, ""),
			unix.Mount("tmpfs", "/etc", "tmpfs", 0, ""),
		); err != nil {
			h.t.Fatal(err)
		}
		f()
	})
}

// onOwnThread runs f on a thread that nothing else uses before or after it. It
// ends the test if f does.
func onOwnThread(t *testing.T, f func()) {
	t.Helper()
	ok := false
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // and never unlock it, which ends the thread
		f()
		ok = true
	}()
	<-done
	if !ok {
		t.FailNow()
	}
}

// ip runs the ip command with each of the given lines as its arguments, and
// returns the output.
func ip(t *testing.T, lines string) string {
	t.Helper()
	var ret strings.Builder
	for line := range strings.Lines(lines) {
		if args := strings.Fields(line); len(args) > 0 {
			out, err := exec.Command(hostCommands["ip"], args...).CombinedOutput()
			if err != nil {
				t.Fatalf("ip %s: %v\n%s", strings.TrimSpace(line), err, out)
			}
			ret.Write(out)
		}
	}
	return ret.String()
}

// hostPolicy lists all policy rules and routes.
func hostPolicy(t *testing.T) string {
	t.Helper()
	return ip(t, `
		-4 -N -d rule show
		-6 -N -d rule show
		-4 -N -d route show table all
		-6 -N -d route show table all`)
}
