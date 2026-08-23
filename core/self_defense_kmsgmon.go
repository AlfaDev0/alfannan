package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type KmsgMonEngine struct {
	mu              sync.RWMutex
	running         bool
	stopCh          chan struct{}
	dmesgAccess     int64
	alerts          int64
	lastAlert       time.Time
	lastLogSize     int64
}

var GlobalKmsgMon *KmsgMonEngine

func InitKmsgMonEngine() *KmsgMonEngine {
	k := &KmsgMonEngine{stopCh: make(chan struct{})}
	GlobalKmsgMon = k
	return k
}

func (ke *KmsgMonEngine) Start() {
	ke.mu.Lock()
	defer ke.mu.Unlock()
	if ke.running {
		return
	}
	ke.running = true
	go ke.loop()
}

func (ke *KmsgMonEngine) loop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ke.stopCh:
			return
		case <-ticker.C:
			ke.checkKmsg()
		}
	}
}

func (ke *KmsgMonEngine) checkKmsg() {
	info, err := os.Stat("/dev/kmsg")
	if err == nil {
		ke.mu.Lock()
		if info.Size() > 0 {
			ke.dmesgAccess++
		}
		ke.mu.Unlock()
	}

	dmesgOut, err := os.ReadFile("/var/log/dmesg")
	if err == nil {
		currentSize := int64(len(dmesgOut))

		ke.mu.Lock()
		if ke.lastLogSize != 0 && currentSize < ke.lastLogSize-1024 {
			ke.alerts++
			ke.lastAlert = time.Now()
		}
		ke.lastLogSize = currentSize
		ke.mu.Unlock()
	}

	kernLog, err := os.ReadFile("/var/log/kern.log")
	if err == nil {
		lines := strings.Split(string(kernLog), "\n")
		for _, line := range lines {
			if strings.Contains(line, "dmesg") || strings.Contains(line, "klog") ||
				strings.Contains(line, "syslog") && strings.Contains(line, "access") {
				ke.mu.Lock()
				ke.dmesgAccess++
				ke.alerts++
				ke.lastAlert = time.Now()
				ke.mu.Unlock()
				break
			}
		}
	}
}

func (ke *KmsgMonEngine) FlushKmsg() {
	os.Truncate("/var/log/dmesg", 0)
	os.Truncate("/var/log/kern.log", 0)
	os.WriteFile("/var/log/dmesg", []byte("Alfannan initialized\n"), 0644)
}

func (ke *KmsgMonEngine) WriteFakeDmesg(path string, count int) {
	data := ""
	for i := 0; i < count; i++ {
		seq := rand.Intn(999999)
		ts := time.Now().UnixNano() / 1000
		msg := randomKmsg()
		data += fmt.Sprintf("<6>[%5d.%06d] %s\n", seq, ts, msg)
	}
	os.WriteFile(path, []byte(data), 0644)
}

func randomKmsg() string {
	msgs := []string{
		"pci 0000:00:00.0: [8086:1237] type 00 class 0x060000",
		"ACPI: LAPIC (acpi_id[0x01] lapic_id[0x00] enabled)",
		"CPU0: Thermal monitoring enabled (TM1)",
		"Freeing unused kernel memory: 2024K",
		"EXT4-fs (sda1): mounted filesystem with ordered data mode",
		"systemd[1]: Started Journal Service",
		"e1000: eth0 NIC Link is Up 1000 Mbps Full Duplex",
		"input: AT Translated Set 2 keyboard as /class/input/input0",
		"Bluetooth: Core ver 2.22",
		"NET: Registered protocol family 10",
	}
	return msgs[rand.Intn(len(msgs))]
}

func (ke *KmsgMonEngine) GetStats() map[string]interface{} {
	ke.mu.RLock()
	defer ke.mu.RUnlock()
	return map[string]interface{}{
		"running":      ke.running,
		"dmesg_access": ke.dmesgAccess,
		"alerts":       ke.alerts,
		"last_alert":   ke.lastAlert,
	}
}

var _ = fmt.Sprintf
