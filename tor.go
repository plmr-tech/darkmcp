package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

//go:embed tor/tor.exe
var torExe []byte

type Tor struct {
	dir     string
	dataDir string
	done    chan struct{}
	mu      sync.Mutex
}

func newTor(dir string) *Tor {
	return &Tor{dir: dir, dataDir: filepath.Join(dir, "tor-data"), done: make(chan struct{})}
}

func (t *Tor) prepare() (string, string, error) {
	exe := filepath.Join(t.dir, "tor.exe")
	want := sha256.Sum256(torExe)
	if have, err := os.ReadFile(exe); err != nil || sha256.Sum256(have) != want {
		if err := os.WriteFile(exe, torExe, 0o700); err != nil {
			return "", "", err
		}
	}
	torrc := filepath.Join(t.dir, "torrc")
	conf := fmt.Sprintf("SocksPort %s\nControlPort %s\nCookieAuthentication 1\nDataDirectory %s\nLog notice file %s\n",
		socksAddr, controlAddr, t.dataDir, filepath.Join(t.dir, "tor.log"))
	if err := os.WriteFile(torrc, []byte(conf), 0o600); err != nil {
		return "", "", err
	}
	return exe, torrc, nil
}

func (t *Tor) supervise(ctx context.Context) {
	defer close(t.done)
	exe, torrc, err := t.prepare()
	if err != nil {
		log.Printf("tor prepare: %v", err)
		return
	}
	job, err := killOnCloseJob()
	if err != nil {
		log.Printf("tor job object: %v", err)
	}
	for {
		cmd := exec.CommandContext(ctx, exe, "-f", torrc)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		log.Print("tor starting")
		err := cmd.Start()
		if err == nil {
			if job != 0 {
				if h, e := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid)); e == nil {
					windows.AssignProcessToJobObject(job, h)
					windows.CloseHandle(h)
				}
			}
			err = cmd.Wait()
		}
		if ctx.Err() != nil {
			return
		}
		log.Printf("tor exited: %v; restarting in 5s", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func killOnCloseJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
		},
	}
	_, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	if err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

func (t *Tor) wait() { <-t.done }

func (t *Tor) command(cmds ...string) ([]string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	cookie, err := os.ReadFile(filepath.Join(t.dataDir, "control_auth_cookie"))
	if err != nil {
		return nil, fmt.Errorf("tor control cookie not ready: %w", err)
	}
	conn, err := net.DialTimeout("tcp", controlAddr, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("tor control port: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(conn)
	send := func(line string) ([]string, error) {
		if _, err := fmt.Fprintf(conn, "%s\r\n", line); err != nil {
			return nil, err
		}
		var out []string
		for {
			s, err := r.ReadString('\n')
			if err != nil {
				return nil, err
			}
			s = strings.TrimRight(s, "\r\n")
			if len(s) < 4 || s[:3] != "250" {
				return nil, fmt.Errorf("tor control: %s", s)
			}
			out = append(out, s[4:])
			if s[3] == ' ' {
				return out, nil
			}
		}
	}
	if _, err := send("AUTHENTICATE " + hex.EncodeToString(cookie)); err != nil {
		return nil, err
	}
	var all []string
	for _, c := range cmds {
		out, err := send(c)
		if err != nil {
			return nil, err
		}
		all = append(all, out...)
	}
	return all, nil
}

func (t *Tor) bootstrap() (string, error) {
	out, err := t.command("GETINFO status/bootstrap-phase")
	if err != nil {
		return "", err
	}
	for _, l := range out {
		if i := bytes.Index([]byte(l), []byte("PROGRESS=")); i >= 0 {
			f := strings.Fields(l[i:])
			if len(f) > 0 {
				return strings.TrimPrefix(f[0], "PROGRESS=") + "%", nil
			}
		}
	}
	return "unknown", nil
}

func (t *Tor) renew() error {
	_, err := t.command("SIGNAL NEWNYM")
	return err
}
