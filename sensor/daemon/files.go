// files.go: the events of the file module.
//
// Where the name comes from differs by event, and the event says which. What is about an open file (a
// create, an open, an fchmod) is named from the object the kernel holds. Everything else is named from
// the string the process passed, made absolute and marked PathSource syscall_arg: by the time the
// result of a call is known, a file that was deleted or renamed has no other name left.
package main

import (
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// userPath makes a path the process passed absolute: against its root when it is chrooted,
// against the cwd or dirfd when it is relative. Symlinks and ".." are resolved textually,
// which is the best that can be done once the object is gone. ok is false when the path is
// relative and the record has nothing to start it from; the event then gets PathUnresolved. odd: the
// place it starts from need not be what it looks like (Path.odd).
func userPath(r *Record, upID, baseID uint16) (full string, ok, odd bool) {
	up := r.str(upID)
	if strings.HasPrefix(up, "/") {
		root, _ := r.path(YE_F_ROOT)
		if root.Full != "" && root.Full != "/" {
			return cleanPath(root.Full + cleanPath(up)), true, root.odd() // up by itself first: ".." does not lead out of a root
		}
		return cleanPath(up), true, false
	}
	base, _ := r.path(baseID)
	if base.Full == "" {
		return up, false, false
	}
	if up == "" { // the descriptor itself
		return base.Full, true, base.odd()
	}
	return cleanPath(base.Full + "/" + up), true, base.odd()
}

// cleanPath is path.Clean for a path that is clean already most of the time.
func cleanPath(p string) string {
	if len(p) > 1 && !strings.Contains(p, "//") && !strings.Contains(p, "/.") && p[len(p)-1] != '/' {
		return p
	}
	return path.Clean(p)
}

// named writes the name of a file into the event and says what is to be known about it.
func (e *Event) named(a *af, p Path) {
	e.S("FileName", p.Name)
	e.S("FolderPath", p.Full)
	if p.Trunc {
		a.T("PathTruncated")
	}
	if p.Other {
		a.T("OtherMountNamespace") // as another mount namespace shows it: through /proc/PID/root, or a descriptor from there
	}
	e.ns = e.ns || p.odd()
	if nonUTF8(p.Full) {
		a.T("NonUtf8")
	}
}

// passed does the same for a path the process passed, and returns it.
func (e *Event) passed(a *af, r *Record, up, base uint16) string {
	full, ok, odd := userPath(r, up, base)
	if full != "" {
		e.S("FileName", path.Base(full))
		e.S("FolderPath", full)
	}
	a.S("PathSource", "syscall_arg")
	if !ok {
		a.T("PathUnresolved")
	}
	e.ns = e.ns || odd
	if nonUTF8(full) {
		a.T("NonUtf8")
	}
	return full
}

// object names the file a call was about: the open file when it was given a descriptor, otherwise the path it
// was given.
func (e *Event) object(a *af, r *Record) string {
	if pt, err := r.path(YE_F_PATH); err == nil && pt.Full != "" {
		e.named(a, pt)
		return pt.Full
	}
	return e.passed(a, r, YE_F_UPATH, YE_F_BASE)
}

// inodeDetail adds what the inode of an open file says, as far as there is one in the record. The size, the
// owner and the number of names of a file that is new are left to the detailed form: they are the defaults.
func (s *Sensor) inodeDetail(e *Event, a *af, r *Record, isNew bool) inoInfo {
	ino, ok := r.inode(YE_F_PATH_INO)
	if !ok {
		return ino
	}
	e.S("FileMode", octal(ino.Mode))
	if !isNew {
		e.I("FileSize", int64(ino.Size))
	}
	if !isNew || s.raw {
		a.I("FileOwnerUid", int64(ino.UID))
	}
	if s.raw {
		a.I("FileOwnerGid", int64(ino.GID))
	}
	if ino.Nlink > 1 {
		a.I("LinkCount", int64(ino.Nlink)) // it has other names than this one
	}
	if t := fileType(ino.Mode); t != "regular" && t != "" {
		a.S("FileType", t)
	}
	if s.raw {
		a.S("FileInode", strconv.FormatUint(ino.Ino, 10)) // as text: a reader that takes numbers for floating point would round it
		a.S("FileDevice", devText(ino.Dev))
		if n := fsName[ino.Magic]; n != "" {
			a.S("FileSystemType", n)
		}
	}
	return ino
}

// openFlags adds the flags an open had.
func (s *Sensor) openFlags(a *af, r *Record) {
	if fl, ok := r.u32(YE_F_FLAGS); ok && s.raw {
		a.S("OpenFlags", openFlagText(uint64(fl)))
	}
}

// devText is a device number as ls and /proc write it. dev has the kernel's own form.
func devText(dev uint32) string {
	return strconv.FormatUint(uint64(dev>>20), 10) + ":" + strconv.FormatUint(uint64(dev&0xfffff), 10)
}

// fileType is the type in the upper bits of a mode.
func fileType(mode uint32) string {
	switch mode & 0xf000 {
	case 0x1000:
		return "fifo"
	case 0x2000:
		return "character_device"
	case 0x4000:
		return "directory"
	case 0x6000:
		return "block_device"
	case 0x8000:
		return "regular"
	case 0xa000:
		return "symlink"
	case 0xc000:
		return "socket"
	}
	return ""
}

// The file systems by the number statfs(2) has for them (include/uapi/linux/magic.h and the sources of xfs,
// zfs and others).
var fsName = map[uint32]string{0xef53: "ext4", 0x58465342: "xfs", 0x9123683e: "btrfs", 0x01021994: "tmpfs", 0x794c7630: "overlay", 0x6969: "nfs", 0xff534d42: "cifs",
	0xfe534d42: "smb2", 0x65735546: "fuse", 0x2fc12fc1: "zfs", 0x4d44: "vfat", 0x2011bab0: "exfat", 0x5346544e: "ntfs", 0x73717368: "squashfs", 0x9660: "iso9660", 0xf2f52010: "f2fs",
	0x858458f6: "ramfs", 0x1cd1: "devpts", 0x9fa0: "proc", 0x62656572: "sysfs", 0x27e0eb: "cgroup", 0x63677270: "cgroup2", 0x64626720: "debugfs", 0x74726163: "tracefs",
	0x73636673: "securityfs", 0xf97cff8c: "selinuxfs", 0x62656570: "configfs", 0x42494e4d: "binfmt_misc", 0xcafe4a11: "bpf", 0x6165676c: "pstore", 0xde5e81e4: "efivarfs",
	0x958458f6: "hugetlbfs", 0x19800202: "mqueue", 0x00c36400: "ceph", 0x01021997: "9p", 0xe0f5e1e2: "erofs", 0x7461636f: "ocfs2", 0x01161970: "gfs2"}

// The open flags (include/uapi/asm-generic/fcntl.h). arm64 has four of them at other places.
var openBits = openFlagBits(armFlags)

func openFlagBits(arm bool) []bitName {
	b := []bitName{{0x40, "O_CREAT"}, {0x80, "O_EXCL"}, {0x100, "O_NOCTTY"}, {0x200, "O_TRUNC"}, {0x400, "O_APPEND"}, {0x800, "O_NONBLOCK"}, {0x101000, "O_SYNC"},
		{0x1000, "O_DSYNC"}, {0x2000, "O_ASYNC"}, {0x4000, "O_DIRECT"}, {0x8000, "O_LARGEFILE"}, {0x410000, "O_TMPFILE"}, {0x10000, "O_DIRECTORY"}, {0x20000, "O_NOFOLLOW"},
		{0x40000, "O_NOATIME"}, {0x80000, "O_CLOEXEC"}, {0x200000, "O_PATH"}}
	if arm {
		at := map[string]uint64{"O_DIRECTORY": 0x4000, "O_NOFOLLOW": 0x8000, "O_DIRECT": 0x10000, "O_LARGEFILE": 0x20000, "O_TMPFILE": 0x404000}
		for i := range b {
			if v := at[b[i].name]; v != 0 {
				b[i].bit = v
			}
		}
	}
	return b
}

// openFlagText writes the flags of an open as strace(1) does, without O_LARGEFILE: the kernel sets it
// for every 64-bit program, and it says nothing.
func openFlagText(v uint64) string {
	out := [...]string{"O_RDONLY", "O_WRONLY", "O_RDWR", "O_ACCMODE"}[v&3]
	v &^= 3
	for _, n := range openBits {
		if v&n.bit == n.bit {
			if n.name != "O_LARGEFILE" {
				out += "|" + n.name
			}
			v &^= n.bit
		}
	}
	if v != 0 {
		out += "|0x" + strconv.FormatUint(v, 16)
	}
	return out
}

// onFile writes the events of the file module. The daemon's own self-check files are recognized
// here and consumed (isCanary in health.go) before any process is looked up.
func (s *Sensor) onFile(r *Record) {
	t := s.clock.wall(r.TS)
	var a af
	e := s.begin(actionOf(r.Kind), t)
	switch r.Kind {
	case YE_K_FILE_CREATE, YE_K_FILE_WRITE, YE_K_FILE_SENS, YE_K_FILE_READ:
		if _, cut := r.bytes(YE_F_UPATH); cut && r.Kind == YE_K_FILE_WRITE { // truncate(2): a path and no open file
			e.passed(&a, r, YE_F_UPATH, YE_F_BASE)
			break
		}
		pt, err := r.path(YE_F_PATH)
		if err != nil || pt.Full == "" {
			s.cnt.decodeErr++
			return
		}
		if r.Kind == YE_K_FILE_CREATE && s.isCanary(r.Tgid, pt.Name, 1) {
			return
		}
		if (r.Kind == YE_K_FILE_SENS || r.Kind == YE_K_FILE_WRITE) && !s.watched(r, e, &a, pt) {
			return
		}
		e.named(&a, pt)
		s.inodeDetail(e, &a, r, r.Kind == YE_K_FILE_CREATE)
		s.openFlags(&a, r)
		if r.Flags&YE_FL_UNNAMED != 0 {
			a.T("Unnamed") // O_TMPFILE: a file with no name in that directory's filesystem, until something links it
		}
	case YE_K_RAWDEV:
		pt, err := r.path(YE_F_PATH)
		if err != nil || pt.Full == "" {
			s.cnt.decodeErr++
			return
		}
		e.named(&a, pt)
		s.inodeDetail(e, &a, r, true) // no size: what the inode of a device has is not the size of the device
		if d, ok := r.u32(YE_F_REQUEST); ok {
			a.S("Device", devText(d)) // its number, whatever name it was opened by
		}
		if fl, ok := r.u32(YE_F_FLAGS); ok {
			a.S("OpenFlags", openFlagText(uint64(fl)))
		}
	case YE_K_FILE_NODE:
		e.passed(&a, r, YE_F_UPATH, YE_F_BASE)
		mode, _ := r.u32(YE_F_MODE)
		if ty := fileType(mode); ty != "" { // 0 stands for a regular file
			a.S("FileType", ty)
		}
		a.S("RequestedMode", octal(mode)) // before the umask of the process
		if d, ok := r.u32(YE_F_FLAGS); ok && (mode&0xf000 == 0x2000 || mode&0xf000 == 0x6000) {
			a.S("Device", strconv.Itoa(int(d>>8&0xfff))+":"+strconv.Itoa(int(d&0xff|d>>12&0xfff00)))
		}
	case YE_K_DIR, YE_K_RMDIR:
		e.passed(&a, r, YE_F_UPATH, YE_F_BASE)
		if mode, ok := r.u32(YE_F_MODE); ok && r.Kind == YE_K_DIR {
			a.S("RequestedMode", octal(mode))
		}
	case YE_K_FILE_LINK:
		old, ok, odd := userPath(r, YE_F_UPATH, YE_F_BASE)
		e.passed(&a, r, YE_F_UPATH2, YE_F_BASE2)
		a.S("HardLinkOf", old)
		s.second(e, &a, old, ok, odd)
	case YE_K_FILE_SYMLINK:
		target := r.str(YE_F_NAME)
		e.passed(&a, r, YE_F_UPATH, YE_F_BASE)
		a.S("SymlinkTarget", target) // as written: a symlink's target is text, not a resolved path
		s.second(e, &a, target, true, false)
	case YE_K_FILE_DELETE:
		full, _, _ := userPath(r, YE_F_UPATH, YE_F_BASE)
		if s.isCanary(r.Tgid, path.Base(full), 2) {
			return
		}
		e.passed(&a, r, YE_F_UPATH, YE_F_BASE)
	case YE_K_FILE_CHMOD:
		e.object(&a, r)
		mode, _ := r.u32(YE_F_MODE)
		e.S("FileMode", octal(mode)) // the new one
		s.before(&a, r)
	case YE_K_FILE_CHOWN:
		e.object(&a, r)
		if b, ok := r.bytes(YE_F_OWNER); ok && len(b) >= 8 {
			// 0xffffffff is how a program says: leave this one as it is.
			if v := le.Uint32(b[0:4]); v != unsetID {
				a.I("NewOwnerUid", int64(v))
				a.S("NewOwnerName", s.users.name(v))
			}
			if v := le.Uint32(b[4:8]); v != unsetID {
				a.I("NewOwnerGid", int64(v))
			}
		}
		s.before(&a, r)
	case YE_K_FILE_CAPS:
		e.object(&a, r)
		if b, ok := r.bytes(YE_F_CAPS); ok {
			if per, inh, eff, ok := fileCaps(b); ok {
				a.S("Permitted", capList(per))
				if inh != 0 {
					a.S("Inheritable", capList(inh))
				}
				if eff {
					a.T("Effective")
				}
			}
		}
		s.before(&a, r)
	case YE_K_FILE_ATTR:
		e.object(&a, r)
		s.attribute(&a, r)
		s.before(&a, r)
	case YE_K_FILE_TIMES:
		e.object(&a, r)
		fileTimes(&a, r)
		s.before(&a, r)
	case YE_K_FILE_RENAME:
		old, ok, odd := userPath(r, YE_F_UPATH, YE_F_BASE)
		e.passed(&a, r, YE_F_UPATH2, YE_F_BASE2)
		e.S("PreviousFileName", path.Base(old))
		e.S("PreviousFolderPath", old)
		s.second(e, &a, old, ok, odd)
		if fl, _ := r.u32(YE_F_FLAGS); fl&2 != 0 {
			a.T("Exchanged") // RENAME_EXCHANGE: the two names changed places, and both files are still there
		}
	}
	if n, ok := r.u64(YE_F_SIZE); ok && r.Kind == YE_K_FILE_WRITE {
		a.I("NewSize", int64(n)) // the file was cut, or extended with nothing, to this length
	}
	if r.Flags&YE_FL_TRUNCATED != 0 {
		a.T("Truncated") // emptied by the open, or cut to NewSize
	}
	s.flagsAndActor(r, e, &a, s.actor(r), t)
}

// second notes what is to be known about the other name in an event with two.
func (s *Sensor) second(e *Event, a *af, name string, ok, odd bool) {
	if !ok {
		a.T("OtherPathUnresolved")
	}
	e.ns = e.ns || odd
	if nonUTF8(name) {
		a.T("OtherNonUtf8")
	}
}

// before adds what the inode says of a file whose attributes were changed through a descriptor.
func (s *Sensor) before(a *af, r *Record) {
	if ino, ok := r.inode(YE_F_PATH_INO); ok && s.raw {
		a.S("FileInode", strconv.FormatUint(ino.Ino, 10))
		a.S("FileDevice", devText(ino.Dev))
		if n := fsName[ino.Magic]; n != "" {
			a.S("FileSystemType", n)
		}
	}
}

// procMagic is the number of the file system that /proc is. Anybody can have something else at that path.
const procMagic = 0x9fa0

// watched compares the path of an opened file with the lists. The kernel side compares one name and
// this the path. false: it was the name alone.
func (s *Sensor) watched(r *Record, e *Event, a *af, pt Path) bool {
	strange := r.Flags&YE_FL_USERNS != 0 || pt.odd()
	if r.Kind == YE_K_FILE_SENS {
		// A path is what the process sees, and in a user namespace of its own anybody can mount a file to
		// where they like. The path of another namespace, or half of one, says no more. There the name
		// is enough, unless it is one that every other program has a file of.
		if ino, _ := r.inode(YE_F_PATH_INO); ino.Magic == procMagic && strings.HasPrefix(pt.Full, "/proc/") && strings.HasPrefix(pt.Full[6:], strconv.FormatUint(uint64(r.Tgid), 10)+"/") {
			s.cnt.unwatched++ // its own memory or environment
			return false
		}
		if !s.watch.reads(pt.Full) {
			if !strange || !s.watch.telling(pt) {
				s.cnt.unwatched++
				return false
			}
			a.T("WatchedNameOnly")
		}
		return true
	}
	ino, _ := r.inode(YE_F_PATH_INO)
	if !controlFS[ino.Magic] {
		return true
	}
	if !s.watch.writes(pt.Full) {
		// Where these file systems belong the path decides. One that is mounted anywhere else
		// is worth a line by itself.
		if !strange && (strings.HasPrefix(pt.Full, "/proc/") || strings.HasPrefix(pt.Full, "/sys/")) {
			s.cnt.unwatched++
			return false
		}
		a.T("WatchedNameOnly")
	}
	a.T("KernelControl") // not a file: a switch of the running kernel
	return true
}

// ---- attributes and times -----------------------------------------------------------------

// The inode flags chattr(1) sets (include/uapi/linux/fs.h, FS_*_FL) and the numbers the other call has for the
// same (FS_XFLAG_*).
var inodeFlags = []bitName{{0x1, "secure_delete"}, {0x2, "undelete"}, {0x4, "compressed"}, {0x8, "sync"}, {0x10, "immutable"}, {0x20, "append_only"}, {0x40, "no_dump"}, {0x80, "no_atime"},
	{0x1000, "index"}, {0x4000, "journal_data"}, {0x8000, "no_tail"}, {0x10000, "dirsync"}, {0x20000, "top_dir"}, {0x40000, "huge_file"}, {0x80000, "extents"}, {0x100000, "verity"},
	{0x200000, "ea_inode"}, {0x800000, "no_cow"}, {0x2000000, "dax"}, {0x10000000, "inline_data"}, {0x20000000, "project_inherit"}, {0x40000000, "casefold"}}
var inodeXFlags = []bitName{{0x1, "realtime"}, {0x2, "preallocated"}, {0x8, "immutable"}, {0x10, "append_only"}, {0x20, "sync"}, {0x40, "no_atime"}, {0x80, "no_dump"},
	{0x100, "realtime_inherit"}, {0x200, "project_inherit"}, {0x400, "no_symlinks"}, {0x800, "extent_size"}, {0x1000, "extent_size_inherit"}, {0x2000, "no_defrag"},
	{0x4000, "filestream"}, {0x8000, "dax"}, {0x10000, "cow_extent_size"}, {0x20000, "verity"}, {0x80000000, "has_attributes"}}

// attribute says what was done to an attribute or to the flags of a file.
func (s *Sensor) attribute(a *af, r *Record) {
	what, _ := r.u32(YE_F_REQUEST)
	switch what {
	case YE_AT_REMOVE:
		a.S("Operation", "remove")
		a.S("Attribute", r.str(YE_F_NAME))
	case YE_AT_IFLAGS, YE_AT_XFLAGS:
		a.S("Operation", "set_flags")
		names, immutable, appendOnly := inodeFlags, uint32(0x10), uint32(0x20)
		if what == YE_AT_XFLAGS {
			names, immutable, appendOnly = inodeXFlags, 0x8, 0x10
		}
		fl, _ := r.u32(YE_F_FLAGS)
		a.S("InodeFlags", flagNames(uint64(fl), names)) // all the file has from now on; "" for none
		if fl&immutable != 0 {
			a.T("Immutable")
		}
		if fl&appendOnly != 0 {
			a.T("AppendOnly")
		}
	default:
		name := r.str(YE_F_NAME)
		a.S("Operation", "set")
		a.S("Attribute", name)
		size, _ := r.u64(YE_F_SIZE)
		a.I("ValueSize", int64(size))
		v, _ := r.bytes(YE_F_VALUE)
		cut := uint64(len(v)) < size || size > 63 // the kernel programs copy 63 bytes of it
		if uint64(len(v)) > size {
			v = v[:size]
		} else if cut && len(v) > 63 {
			v = v[:63]
		}
		if strings.HasPrefix(name, "system.posix_acl_") {
			if acl, ok := s.aclText(v, cut); ok {
				a.S("Acl", acl)
				return
			}
		}
		if len(v) > 0 {
			a.S("Value", s.red.apply(valueText(v)))
			if cut {
				a.T("ValueTruncated")
			}
		}
	}
}

// valueText writes the value of an attribute: text as it is, without the NUL some programs store
// with it, anything else as hex digits.
func valueText(v []byte) string {
	text := v
	for len(text) > 0 && text[len(text)-1] == 0 {
		text = text[:len(text)-1]
	}
	for i := 0; i < len(text); {
		c, n := utf8.DecodeRune(text[i:])
		if c < 0x20 || c == 0x7f || (c == utf8.RuneError && n == 1 && len(text)-i > 3) {
			b := make([]byte, 0, 2+2*len(v))
			b = append(b, "0x"...)
			for _, x := range v {
				b = append(b, hexdig[x>>4], hexdig[x&15])
			}
			return string(b)
		}
		i += n
	}
	return string(text)
}

// aclText writes an access list the way getfacl(1) does on one line: user::rw-,user:anna:r--,group::r--.
// The value is a version (2) and entries of tag, permissions and id (struct posix_acl_xattr_entry).
func (s *Sensor) aclText(v []byte, cut bool) (string, bool) {
	if len(v) < 4 || le.Uint32(v) != 2 {
		return "", false
	}
	var out []string
	for v = v[4:]; len(v) >= 8; v = v[8:] {
		tag, perm, id := le.Uint16(v), le.Uint16(v[2:]), le.Uint32(v[4:])
		who := ""
		switch tag {
		case 0x01:
			who = "user::"
		case 0x02:
			who = "user:" + s.users.name(id) + ":"
		case 0x04:
			who = "group::"
		case 0x08:
			who = "group:" + strconv.FormatUint(uint64(id), 10) + ":"
		case 0x10:
			who = "mask::"
		case 0x20:
			who = "other::"
		default:
			return "", false
		}
		p := []byte("---")
		for i, c := range []byte("rwx") {
			if perm&(4>>i) != 0 {
				p[i] = c
			}
		}
		out = append(out, who+string(p))
	}
	if cut {
		out = append(out, "...")
	}
	return strings.Join(out, ","), true
}

// fileTimes says which times a file was given: when it was last read, and when it was last changed.
func fileTimes(a *af, r *Record) {
	b, ok := r.bytes(YE_F_TIMES)
	form, _ := r.u32(YE_F_FLAGS)
	if !ok || len(b) < 32 {
		return
	}
	for i, name := range []string{"AccessTime", "ModificationTime"} {
		var sec, frac int64
		if form&1 != 0 { // 32 bits each
			step := 8
			if form&^1 == YE_TF_UTIMBUF {
				step = 4
			} else {
				frac = int64(le.Uint32(b[i*step+4:]))
			}
			sec = int64(int32(le.Uint32(b[i*step:])))
		} else {
			step := 16
			if form == YE_TF_UTIMBUF {
				step = 8
			} else {
				frac = int64(le.Uint64(b[i*step+8:]) & 0xffffffff)
			}
			sec = int64(le.Uint64(b[i*step:]))
		}
		switch {
		case form&^1 == YE_TF_TIMESPEC && frac == 0x3fffffff:
			a.S(name, "now")
			continue
		case form&^1 == YE_TF_TIMESPEC && frac == 0x3ffffffe:
			continue // left as it was
		case form&^1 == YE_TF_TIMEVAL:
			frac *= 1000
		}
		if sec < -1<<33 || sec > 1<<38 { // no file system stores that, and no reader takes such a year
			a.I(name+"Seconds", sec)
			continue
		}
		a.S(name, isoTime(time.Unix(sec, frac)))
	}
}
