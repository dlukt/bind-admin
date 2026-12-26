package bind

import (
	"errors"
	"os"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"
)

const accessACL = "system.posix_acl_access"

type fileMetadata struct {
	UID  int         `json:"uid"`
	GID  int         `json:"gid"`
	Mode os.FileMode `json:"mode"`
	ACL  []byte      `json:"acl,omitempty"`
}

func (m fileMetadata) matches(other fileMetadata) bool {
	return m.Mode == other.Mode && m.UID == other.UID && m.GID == other.GID && slices.Equal(m.ACL, other.ACL)
}

func inspectFileMetadata(file *os.File, info os.FileInfo) (fileMetadata, error) {
	identity := info.Sys().(*syscall.Stat_t)
	metadata := fileMetadata{
		UID: int(identity.Uid), GID: int(identity.Gid),
		Mode: info.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky),
	}
	size, err := unix.Fgetxattr(int(file.Fd()), accessACL, nil)
	switch {
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP):
		return metadata, nil
	case err != nil:
		return metadata, err
	}
	acl := make([]byte, size)
	n, err := unix.Fgetxattr(int(file.Fd()), accessACL, acl)
	if err != nil {
		return metadata, err
	}
	metadata.ACL = acl[:n]
	return metadata, nil
}

func (m fileMetadata) install(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	identity := info.Sys().(*syscall.Stat_t)
	uid, gid := -1, -1
	if m.UID >= 0 && int(identity.Uid) != m.UID {
		uid = m.UID
	}
	if m.GID >= 0 && int(identity.Gid) != m.GID {
		gid = m.GID
	}
	// In the Debian managed directory, setgid assigns the bind group
	// even when the app user cannot chown a file to that group.
	if uid != -1 || gid != -1 {
		if err := file.Chown(uid, gid); err != nil {
			return err
		}
	}
	if len(m.ACL) != 0 {
		if err := file.Chmod(m.Mode); err != nil {
			return err
		}
		return unix.Fsetxattr(int(file.Fd()), accessACL, m.ACL, 0)
	}
	// Do not broaden an inherited default ACL when setting the file mode.
	err = unix.Fremovexattr(int(file.Fd()), accessACL)
	if err != nil && !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
		return err
	}
	return file.Chmod(m.Mode)
}
