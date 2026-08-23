package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type X11MonEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	x11Display  string
	wayland     bool
	x11Active   bool
	screenCount int
	resolution  string
	alerts      int64
}

var GlobalX11Mon *X11MonEngine

func InitX11MonEngine() *X11MonEngine {
	x := &X11MonEngine{stopCh: make(chan struct{})}
	GlobalX11Mon = x
	return x
}

func (xe *X11MonEngine) Start() {
	xe.mu.Lock()
	defer xe.mu.Unlock()
	if xe.running {
		return
	}
	xe.running = true
	xe.detect()
	go xe.loop()
}

func (xe *X11MonEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-xe.stopCh:
			return
		case <-ticker.C:
			xe.detect()
		}
	}
}

func (xe *X11MonEngine) detect() {
	display := os.Getenv("DISPLAY")
	waylandDisplay := os.Getenv("WAYLAND_DISPLAY")
	xdgSession := os.Getenv("XDG_SESSION_TYPE")

	xe.mu.Lock()
	defer xe.mu.Unlock()

	if display != "" {
		xe.x11Display = display
		xe.x11Active = true
	}

	if waylandDisplay != "" || strings.EqualFold(xdgSession, "wayland") {
		xe.wayland = true
	}

	if _, err := os.Stat("/tmp/.X0-lock"); err == nil {
		xe.x11Active = true
		if xe.x11Display == "" {
			xe.x11Display = ":0"
		}
	}

	data, err := os.ReadFile("/proc/self/environ")
	if err == nil {
		env := string(data)
		if strings.Contains(env, "DISPLAY=") {
			xe.x11Active = true
		}
	}
}

func (xe *X11MonEngine) WriteFakeX11(dir string) {
	os.MkdirAll(dir, 0755)
	os.WriteFile(dir+("/X0-lock"), []byte(""), 0644)
	os.WriteFile(dir+("/X11-unix/X0"), []byte(""), 0644)
	os.WriteFile(dir+("/Xauthority"), []byte(fmt.Sprintf("%04x%04x", rand.Intn(0xFFFF), rand.Intn(0xFFFF))), 0600)
}

func (xe *X11MonEngine) WriteFakeXAuthority(path string) {
	data := make([]byte, 128)
	for i := range data {
		data[i] = byte(rand.Intn(256))
	}
	os.WriteFile(path, data, 0600)
}

func (xe *X11MonEngine) WriteFakeDisplayEnv(path string) {
	displays := []string{":0", ":1", ":0.0"}
	display := displays[rand.Intn(len(displays))]
	os.WriteFile(path, []byte(fmt.Sprintf("DISPLAY=%s\nWAYLAND_DISPLAY=wayland-0\nXDG_SESSION_TYPE=wayland\n", display)), 0644)
}

func (xe *X11MonEngine) IsDisplayActive() bool {
	xe.mu.RLock()
	defer xe.mu.RUnlock()
	return xe.x11Active || xe.wayland
}

func (xe *X11MonEngine) GetStats() map[string]interface{} {
	xe.mu.RLock()
	defer xe.mu.RUnlock()
	return map[string]interface{}{
		"running":    xe.running,
		"x11":        xe.x11Active,
		"display":    xe.x11Display,
		"wayland":    xe.wayland,
		"alerts":     xe.alerts,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
