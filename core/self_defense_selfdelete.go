package core

import (
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

type SelfDeleteEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	deleted     bool
	deletedAt   time.Time
	fd          int
}

var GlobalSelfDelete *SelfDeleteEngine

func InitSelfDeleteEngine() *SelfDeleteEngine {
	s := &SelfDeleteEngine{stopCh: make(chan struct{})}
	GlobalSelfDelete = s
	return s
}

func (sd *SelfDeleteEngine) Start() {
	sd.mu.Lock()
	defer sd.mu.Unlock()
	if sd.running {
		return
	}
	sd.running = true
}

func (sd *SelfDeleteEngine) Stop() {
	close(sd.stopCh)
	sd.mu.Lock()
	sd.running = false
	sd.mu.Unlock()
}

func (sd *SelfDeleteEngine) DeleteSelf() error {
	selfPath, err := os.Executable()
	if err != nil {
		return err
	}

	err = os.Remove(selfPath)
	if err != nil {
		return err
	}

	sd.mu.Lock()
	sd.deleted = true
	sd.deletedAt = time.Now()
	sd.mu.Unlock()

	return nil
}

func (sd *SelfDeleteEngine) DeleteSelfAfter(d time.Duration) {
	go func() {
		time.Sleep(d)
		sd.DeleteSelf()
	}()
}

func (sd *SelfDeleteEngine) DeleteSelfOnSignal(sig os.Signal) {
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, sig.(syscall.Signal))
		select {
		case <-sigCh:
			sd.DeleteSelf()
		case <-sd.stopCh:
			return
		}
	}()
}

func (sd *SelfDeleteEngine) OverwriteSelf() error {
	selfPath, err := os.Executable()
	if err != nil {
		return err
	}

	f, err := os.OpenFile(selfPath, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()

	f.WriteString("#!/bin/bash\nexit 0\n")
	f.Sync()
	os.Chmod(selfPath, 0755)

	sd.mu.Lock()
	sd.deleted = true
	sd.deletedAt = time.Now()
	sd.mu.Unlock()

	return nil
}

func (sd *SelfDeleteEngine) RenameSelf(newName string) error {
	selfPath, err := os.Executable()
	if err != nil {
		return err
	}

	dir := "/dev/shm"
	newPath := dir + "/" + newName
	err = os.Rename(selfPath, newPath)
	if err != nil {
		return err
	}

	return nil
}

func (sd *SelfDeleteEngine) IsDeleted() bool {
	sd.mu.RLock()
	defer sd.mu.RUnlock()
	return sd.deleted
}

func (sd *SelfDeleteEngine) GetStats() map[string]interface{} {
	sd.mu.RLock()
	defer sd.mu.RUnlock()
	return map[string]interface{}{
		"running":    sd.running,
		"deleted":    sd.deleted,
		"deleted_at": sd.deletedAt,
	}
}
