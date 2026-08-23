package core

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ─── File Descriptor Guard Engine ──────────────────────────────
// حماية وإخفاء واصفات الملفات

type FDGuardEngine struct {
	mu           sync.RWMutex
	running      bool
	stopCh       chan struct{}
	hiddenFDs    map[int]string
	redirects    map[int]int
	operations   int64
	lastOpAt     time.Time
}

var GlobalFDGuard *FDGuardEngine

func InitFDGuardEngine() *FDGuardEngine {
	f := &FDGuardEngine{
		stopCh:    make(chan struct{}),
		hiddenFDs: make(map[int]string),
		redirects: make(map[int]int),
	}
	GlobalFDGuard = f
	return f
}

func (fg *FDGuardEngine) Start() {
	fg.mu.Lock()
	defer fg.mu.Unlock()
	if fg.running {
		return
	}
	fg.running = true
}

func (fg *FDGuardEngine) Stop() {
	close(fg.stopCh)
	fg.mu.Lock()
	fg.running = false
	fg.mu.Unlock()
}

func (fg *FDGuardEngine) HideFD(fd int) error {
	fdPath := fmt.Sprintf("/proc/self/fd/%d", fd)
	targetPath := fmt.Sprintf("/dev/shm/.fd_%d_%d", fd, time.Now().UnixNano())

	os.MkdirAll(targetPath, 0755)

	err := syscall.Mount(targetPath, fdPath, "", syscall.MS_BIND, "")
	if err != nil {
		fakeContent := fmt.Sprintf("socket:[%d]", time.Now().UnixNano()/1000)
		os.WriteFile(fdPath, []byte(fakeContent), 0644)
	}

	fg.mu.Lock()
	fg.hiddenFDs[fd] = targetPath
	fg.operations++
	fg.lastOpAt = time.Now()
	fg.mu.Unlock()

	return nil
}

func (fg *FDGuardEngine) HideAllFDs() {
	fdDir := fmt.Sprintf("/proc/self/fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return
	}

	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if fd > 2 {
			fg.HideFD(fd)
		}
	}
}

func (fg *FDGuardEngine) ReplaceFDPath(fd int, fakePath string) error {
	fdLink := fmt.Sprintf("/proc/self/fd/%d", fd)
	os.Remove(fdLink)
	os.Symlink(fakePath, fdLink)

	fg.mu.Lock()
	fg.hiddenFDs[fd] = fakePath
	fg.operations++
	fg.lastOpAt = time.Now()
	fg.mu.Unlock()

	return nil
}

func (fg *FDGuardEngine) Dup2(oldfd, newfd int) error {
	_, _, errno := syscall.Syscall(syscall.SYS_DUP2, uintptr(oldfd), uintptr(newfd), 0)
	if errno != 0 {
		return errno
	}

	fg.mu.Lock()
	fg.redirects[newfd] = oldfd
	fg.operations++
	fg.lastOpAt = time.Now()
	fg.mu.Unlock()

	return nil
}

func (fg *FDGuardEngine) RedirectToDevNull(fd int) error {
	nullFd, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err != nil {
		return err
	}

	return fg.Dup2(int(nullFd.Fd()), fd)
}

func (fg *FDGuardEngine) ListOpenFDs() (map[int]string, error) {
	fdDir := fmt.Sprintf("/proc/self/fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return nil, err
	}

	fds := make(map[int]string)
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}

		link, err := os.Readlink(filepath.Join(fdDir, entry.Name()))
		if err != nil {
			link = "unknown"
		}

		fds[fd] = link
	}

	return fds, nil
}

func (fg *FDGuardEngine) Cleanup() {
	for fd, target := range fg.hiddenFDs {
		fdPath := fmt.Sprintf("/proc/self/fd/%d", fd)
		syscall.Unmount(fdPath, syscall.MNT_DETACH)
		os.RemoveAll(target)

		fg.mu.Lock()
		delete(fg.hiddenFDs, fd)
		fg.mu.Unlock()
	}
}

func (fg *FDGuardEngine) GetStats() map[string]interface{} {
	fg.mu.RLock()
	defer fg.mu.RUnlock()
	return map[string]interface{}{
		"running":     fg.running,
		"hidden_fds":  len(fg.hiddenFDs),
		"redirects":   len(fg.redirects),
		"operations":  fg.operations,
		"last_op":     fg.lastOpAt,
	}
}

var _ = strings.Join
