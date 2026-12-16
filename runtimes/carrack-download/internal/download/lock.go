package download

import (
	"os"
	"path/filepath"
	"syscall"
)

type fileLock struct {
	file *os.File
}

func acquireFileLock(stateDirectory, logicalPath string) (*fileLock, error) {
	if !filepath.IsAbs(stateDirectory) {
		return nil, NewError(ErrorInvalidRequest, "lock.validate", false, nil)
	}
	if err := os.MkdirAll(stateDirectory, 0o700); err != nil {
		return nil, NewError(ErrorLocalIO, "lock.mkdir", false, err)
	}
	lockPath := filepath.Join(stateDirectory, logicalPathDigest(logicalPath)+".lock")
	file, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, NewError(ErrorLocalIO, "lock.open", false, err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		if err == syscall.EWOULDBLOCK || err == syscall.EAGAIN {
			return nil, NewError(ErrorDestinationConflict, "lock.acquire", false, err)
		}
		return nil, NewError(ErrorLocalIO, "lock.acquire", false, err)
	}
	return &fileLock{file: file}, nil
}

func (l *fileLock) close() {
	if l == nil || l.file == nil {
		return
	}
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	_ = l.file.Close()
}
