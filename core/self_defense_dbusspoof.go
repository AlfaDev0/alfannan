package core

import (
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

type DbusSpoofEngine struct {
	mu         sync.RWMutex
	running    bool
	stopCh     chan struct{}
	messages   int64
	lastMsg    time.Time
}

var GlobalDbusSpoof *DbusSpoofEngine

var dbusMethods = []string{
	"org.freedesktop.DBus.Properties.Get",
	"org.freedesktop.DBus.Introspectable.Introspect",
	"org.freedesktop.systemd1.Manager.ListUnits",
	"org.freedesktop.login1.Manager.ListSessions",
	"org.freedesktop.hostname1.Describe",
	"org.freedesktop.timedate1.ListTimezones",
	"org.freedesktop.NetworkManager.GetDevices",
	"org.freedesktop.UDisks2.Filesystem.Mount",
	"org.freedesktop.Avahi.Server.GetHostName",
}

var dbusObjects = []string{
	"/org/freedesktop/DBus",
	"/org/freedesktop/systemd1",
	"/org/freedesktop/login1",
	"/org/freedesktop/hostname1",
	"/org/freedesktop/timedate1",
	"/org/freedesktop/NetworkManager",
	"/org/freedesktop/UDisks2",
}

func InitDbusSpoofEngine() *DbusSpoofEngine {
	d := &DbusSpoofEngine{stopCh: make(chan struct{})}
	GlobalDbusSpoof = d
	return d
}

func (ds *DbusSpoofEngine) Start() {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if ds.running {
		return
	}
	ds.running = true
}

func (ds *DbusSpoofEngine) Stop() {
	close(ds.stopCh)
	ds.mu.Lock()
	ds.running = false
	ds.mu.Unlock()
}

func (ds *DbusSpoofEngine) SendMethodCall(dest, path, iface, method string) {
	args := []string{"send", "--system", "--dest=" + dest, path, iface, method}
	exec.Command("dbus-send", args...).Run()

	ds.mu.Lock()
	ds.messages++
	ds.lastMsg = time.Now()
	ds.mu.Unlock()
}

func (ds *DbusSpoofEngine) SendRandomCall() {
	dest := "org.freedesktop.DBus"
	path := dbusObjects[rand.Intn(len(dbusObjects))]
	method := dbusMethods[rand.Intn(len(dbusMethods))]
	iface := strings.SplitN(method, ".", 2)[0]

	ds.SendMethodCall(dest, path, iface, method)
}

func (ds *DbusSpoofEngine) EmitSignal(iface, member string) {
	args := []string{"send", "--system", "--type=signal",
		"--dest=org.freedesktop.DBus",
		"/org/freedesktop/DBus",
		iface, member}
	exec.Command("dbus-send", args...).Run()

	ds.mu.Lock()
	ds.messages++
	ds.lastMsg = time.Now()
	ds.mu.Unlock()
}

func (ds *DbusSpoofEngine) EmitPropertiesChanged(iface string, props map[string]string) {
	for key, val := range props {
		args := []string{"send", "--system", "--type=signal",
			"--dest=org.freedesktop.DBus",
			"/org/freedesktop/DBus",
			"org.freedesktop.DBus.Properties",
			"PropertiesChanged",
			"string:" + iface,
			"array:string:" + key + ":" + val}
		exec.Command("dbus-send", args...).Run()
	}

	ds.mu.Lock()
	ds.messages++
	ds.lastMsg = time.Now()
	ds.mu.Unlock()
}

func (ds *DbusSpoofEngine) WriteFakeSystemdUnit(name string) {
	content := fmt.Sprintf(`[D-BUS Service]
Name=org.freedesktop.%s
Exec=/usr/lib/systemd/systemd-%s
User=root
SystemdService=%s.service
`, name, strings.ToLower(name), strings.ToLower(name))

	path := fmt.Sprintf("/usr/share/dbus-1/system-services/org.freedesktop.%s.service", name)
	os.MkdirAll("/usr/share/dbus-1/system-services", 0755)
	os.WriteFile(path, []byte(content), 0644)

	ds.mu.Lock()
	ds.messages++
	ds.lastMsg = time.Now()
	ds.mu.Unlock()
}

func (ds *DbusSpoofEngine) Flood(count int) {
	for i := 0; i < count; i++ {
		ds.SendRandomCall()
		time.Sleep(time.Duration(100+rand.Intn(500)) * time.Millisecond)
	}
}

func (ds *DbusSpoofEngine) GetStats() map[string]interface{} {
	ds.mu.RLock()
	defer ds.mu.RUnlock()
	return map[string]interface{}{
		"running":   ds.running,
		"messages":  ds.messages,
		"last_msg":  ds.lastMsg,
	}
}
