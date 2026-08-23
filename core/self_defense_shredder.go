package core

import (
	"crypto/rand"
	"io"
	"os"
	"sync"
	"time"
)

// ─── Secure File Shredder Engine ───────────────────────────────
// حذف آمن للملفات بمعايير DoD 5220.22-M

type ShredderEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	shredded    int64
	bytesWiped  int64
	lastShredAt time.Time
}

var GlobalShredder *ShredderEngine

type ShredPass int

const (
	PassZeros  ShredPass = 0
	PassOnes   ShredPass = 1
	PassRandom ShredPass = 2
)

func InitShredderEngine() *ShredderEngine {
	s := &ShredderEngine{
		stopCh: make(chan struct{}),
	}
	GlobalShredder = s
	return s
}

func (se *ShredderEngine) Start() {
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.running {
		return
	}
	se.running = true
}

func (se *ShredderEngine) Stop() {
	close(se.stopCh)
	se.mu.Lock()
	se.running = false
	se.mu.Unlock()
}

func (se *ShredderEngine) Shred(path string, passes int) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}

	size := info.Size()

	for pass := 0; pass < passes; pass++ {
		err = se.writePass(path, size, ShredPass(pass%3))
		if err != nil {
			return err
		}
	}

	os.Remove(path)

	se.mu.Lock()
	se.shredded++
	se.bytesWiped += size
	se.lastShredAt = time.Now()
	se.mu.Unlock()

	return nil
}

func (se *ShredderEngine) ShredDoD(path string) error {
	return se.Shred(path, 3)
}

func (se *ShredderEngine) ShredGutmann(path string) error {
	return se.Shred(path, 35)
}

func (se *ShredderEngine) writePass(path string, size int64, pass ShredPass) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()

	bufSize := int64(4096)
	if size < bufSize {
		bufSize = size
	}

	buf := make([]byte, bufSize)

	var written int64
	for written < size {
		remaining := size - written
		if remaining < bufSize {
			buf = buf[:remaining]
		}

		switch pass {
		case PassZeros:
			for i := range buf {
				buf[i] = 0
			}
		case PassOnes:
			for i := range buf {
				buf[i] = 0xFF
			}
		case PassRandom:
			rand.Read(buf)
		}

		n, err := f.WriteAt(buf, written)
		if err != nil {
			return err
		}
		written += int64(n)
	}

	f.Sync()
	return nil
}

func (se *ShredderEngine) ShredDir(dir string, passes int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		fullPath := dir + "/" + entry.Name()
		se.Shred(fullPath, passes)
	}

	return nil
}

func (se *ShredderEngine) WipeFreeSpace(path string) error {
	f, err := os.CreateTemp(path, ".wipe_")
	if err != nil {
		return err
	}

	buf := make([]byte, 1024*1024)
	for {
		_, err := f.Write(buf)
		if err != nil {
			break
		}
	}
	f.Close()

	os.Remove(f.Name())

	return nil
}

func (se *ShredderEngine) GetStats() map[string]interface{} {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return map[string]interface{}{
		"running":     se.running,
		"shredded":    se.shredded,
		"bytes_wiped": se.bytesWiped,
		"last_shred":  se.lastShredAt,
	}
}

var _ = io.Discard
