package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	serviceName = "darkmcp"
	displayName = "DarkMCP"
	description = "Tor-backed MCP server for searching and fetching .onion sites."
	mcpAddr     = "127.0.0.1:8765"
	socksAddr   = "127.0.0.1:9050"
	controlAddr = "127.0.0.1:9051"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		isService, err := svc.IsWindowsService()
		if err == nil && isService {
			runService()
			return
		}
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "install":
		err = install()
	case "uninstall":
		err = uninstall()
	case "start":
		err = control(func(s *mgr.Service) error { return s.Start() })
	case "stop":
		err = control(func(s *mgr.Service) error {
			_, err := s.Control(svc.Stop)
			return err
		})
	case "run":
		err = runConsole()
	case "version":
		fmt.Println(version)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: darkmcp <command>

  install     register the Windows service (run as administrator)
  uninstall   remove the Windows service
  start       start the service
  stop        stop the service
  run         run in the console until Ctrl+C
  version     print the version`)
}

func dataDir() string {
	return filepath.Join(os.Getenv("ProgramData"), serviceName)
}

func serve(ctx context.Context) error {
	dir := dataDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	logFile, err := os.OpenFile(filepath.Join(dir, "darkmcp.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer logFile.Close()
	log.SetOutput(logFile)
	log.Printf("darkmcp %s starting", version)

	tor := newTor(dir)
	go tor.supervise(ctx)

	srv := newMCPServer(tor)
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Printf("mcp listening on http://%s/mcp", mcpAddr)

	select {
	case <-ctx.Done():
	case err := <-errc:
		return err
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(shutdown)
	tor.wait()
	log.Print("darkmcp stopped")
	return nil
}

func runConsole() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fmt.Printf("darkmcp %s: MCP on http://%s/mcp, log in %s\n", version, mcpAddr, dataDir())
	return serve(ctx)
}

type handler struct{}

func (handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		case err := <-done:
			cancel()
			if err != nil {
				log.Printf("serve: %v", err)
				return false, 1
			}
			return false, 0
		}
	}
}

func runService() {
	if err := svc.Run(serviceName, handler{}); err != nil {
		log.Printf("service: %v", err)
	}
}

func install() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		s.Close()
		return fmt.Errorf("service %q already exists", serviceName)
	}
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName: displayName,
		Description: description,
		StartType:   mgr.StartAutomatic,
	})
	if err != nil {
		return err
	}
	defer s.Close()
	s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}, 86400)
	if err := s.Start(); err != nil {
		return err
	}
	fmt.Printf("service %q installed and started: %s\n", serviceName, exe)
	return nil
}

func uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	s.Control(svc.Stop)
	if err := s.Delete(); err != nil {
		return err
	}
	fmt.Printf("service %q removed\n", serviceName)
	return nil
}

func control(fn func(*mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	return fn(s)
}
