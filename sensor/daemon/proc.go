// proc.go: the process cache. Every event is attributed through it, so file and network
// events carry the image and command line captured at exec, not whatever the process
// claims to be later.
package main

import (
	"os"
	"slices"
	"strconv"
	"strings"
)

// procView is where the kernel's own numbering of processes can be looked up. The process ids
// in events are the kernel's. /proc shows those only in the host's PID namespace: in a
// container without it, /proc numbers the container's processes, and a lookup there finds
// nothing or, worse, another process with the same number. So the view is /proc on the host,
// the host's /proc wherever a container has it mounted (--procfs), and otherwise nothing.
type procView struct {
	root string // "" : there is no such view, nothing is looked up
}

// on reports whether there is a view at all.
func (v procView) on() bool { return v.root != "" }

// path names a file of process pid in the view. leaf starts with a slash, or is empty for the
// directory of the process itself.
func (v procView) path(pid uint32, leaf string) string {
	return v.root + "/" + strconv.FormatUint(uint64(pid), 10) + leaf
}

// gone reports that the process certainly no longer exists. Without a view nothing is certain.
func (v procView) gone(pid uint32) bool {
	if !v.on() {
		return false
	}
	_, err := os.Stat(v.path(pid, ""))
	return err != nil && os.IsNotExist(err)
}

// read returns a file of a process. false means there is no view or the file cannot be read.
func (v procView) read(pid uint32, leaf string) ([]byte, bool) {
	if !v.on() {
		return nil, false
	}
	b, err := os.ReadFile(v.path(pid, leaf))
	return b, err == nil
}

// initPidNs is the inode number of the initial PID namespace, PROC_PID_INIT_INO in the kernel's
// include/linux/proc_ns.h. It has not changed since namespaces got inodes (Linux 3.8), and
// systemd tells the host's namespace the same way. The self-check is the second opinion: its
// events carry the daemon's process id as the kernel numbers it.
const initPidNs = 0xEFFFFFFC

// selfIn returns this process's id as the proc filesystem mounted at dir numbers it: in the
// host's /proc that is the kernel's number for it, whatever namespace the process is in.
func selfIn(dir string) (uint32, error) {
	t, err := os.Readlink(strings.TrimRight(dir, "/") + "/self")
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(t, 10, 32)
	if err != nil || n == 0 {
		return 0, os.ErrInvalid
	}
	return uint32(n), nil
}

// pidNamespace says whether this process runs in the host's PID namespace: "host", "own", or
// "unknown" when link (normally /proc/self/ns/pid) cannot be read or has another form.
func pidNamespace(link string) string {
	t, err := os.Readlink(link)
	if err != nil || !strings.HasPrefix(t, "pid:[") || !strings.HasSuffix(t, "]") {
		return "unknown"
	}
	n, err := strconv.ParseUint(t[5:len(t)-1], 10, 64)
	if err != nil {
		return "unknown"
	}
	if n == initPidNs {
		return "host"
	}
	return "own"
}

// How the cache works
//
// An entry (Proc) is one image of one process. Entries are found in two ways: by key (process
// id and start time), which is exact, and by process id alone, which gives the newest entry
// with that id. The second way is for the places where a record names a process only by its
// id: a parent, a tracer.
// An entry is made from a fork record (a copy of the forker's entry), replaced by an exec
// record, made from a snapshot record at start, or made as a placeholder when an event arrives
// from a process the cache has never heard of. It goes away a few seconds after the exit
// record, or when the sweep finds the process gone, or by eviction when the cache is full.

// procKey identifies a process for good. The kernel reuses process ids; the start time (of the
// thread group leader, in boot-time nanoseconds) tells two users of one id apart.
type procKey struct {
	pid   uint32
	start uint64
}

// Proc is one process image: what a pid is running since its last exec (or its fork, if it
// has not exec'd).
type Proc struct {
	Pid, PPid    uint32     // the kernel's numbers; PPid as it was at the fork, exec or snapshot
	Start        uint64     // start time of the process (CLOCK_BOOTTIME ns): with Pid, the key
	FileName     string     // last component of FolderPath, or [name] for a kernel thread
	FolderPath   string     // the executed file as the kernel resolved it; ends in " (deleted)" if it was unlinked
	CmdLine      string     // already redacted
	UniqueID     string     // see Sensor.uniqueID
	CreationTime string     // time of the exec; the start time for an entry from a fork or the snapshot
	Account      string     // name for Creds[0], the real user id
	SHA256       string     // of the executed file, with --hash
	ContainerID  string     // the container its control group belongs to, "" on the host (container.go)
	Unit         string     // the systemd unit of its control group
	Creds        credSet    // as of the last exec, snapshot or credential change
	steps        []credStep // the changes of ids this program run has made, for CredentialsChanged (tookOn)
	LoginUID     uint32     // audit login id, unsetID if none
	Session      uint32     // audit session, unsetID if none
	Known        bool       // false: no exec, fork or snapshot was seen for it
	Execd        bool       // has exec'd since it was forked
	exitedAt     uint64     // kernel time of the exit record, 0 while the process runs
}

// credStep is one change of a process's ids.
type credStep struct{ from, to credSet }

// tookOn notes that the process has these ids now and says whether that is worth an event. sshd and
// sudo go back and forth between root and the user they work for, ten and more times for one logon:
// each step between two sets of ids is one event for a run of the program, the same step again is
// none. Unless the process had no right to take it: a daemon that gave up root for good and is root
// again got there through a hole in the kernel, whatever it was before.
func (p *Proc) tookOn(now credSet) bool {
	step := credStep{p.Creds, now}
	p.Creds = now
	if slices.Contains(p.steps, step) {
		return !step.from.mayTake(now)
	}
	if len(p.steps) == maxCreds {
		p.steps = slices.Delete(p.steps, 0, 1)
	}
	p.steps = append(p.steps, step)
	return true
}

// mayTake says whether a process with these ids can switch to the others by itself: root to any, the
// rest among the real, effective, saved and file system ids they have (setresuid(2)).
func (c credSet) mayTake(to credSet) bool {
	if c[4] == 0 {
		return true
	}
	for i, id := range to {
		if k := i % 2; id != c[k] && id != c[k+2] && id != c[k+4] && id != c[k+6] {
			return false
		}
	}
	return true
}

const maxCreds = 32

// What the kernel reports for an audit login id or session that was never set.
const unsetID = 0xffffffff

// Cache is the process table of the daemon. It is used from one goroutine only and has no lock.
type Cache struct {
	byKey     map[procKey]*Proc // every entry, by (pid, start)
	byPid     map[uint32]*Proc  // the newest entry for a process id
	grave     []*Proc           // exited processes waiting to be dropped, in the order they arrived
	max       int               // most entries held; 0: no limit
	evictions int64             // entries of processes not known to have exited that were dropped to make room
	proc      procView          // where a process id of the kernel's can be looked up, if anywhere
}

// newCache returns a cache that holds at most max processes (0: no limit). The limit is a
// memory bound, not a tuning knob: a host that really runs more processes than that gets
// events with less context, and the heartbeat says so (CacheEvictions, UnknownActors).
func newCache(max int) *Cache {
	return &Cache{byKey: make(map[procKey]*Proc), byPid: make(map[uint32]*Proc), max: max}
}

// get finds an entry by its exact key, pid the newest entry with a process id; size is the
// number of entries.
func (c *Cache) get(pid uint32, start uint64) *Proc { return c.byKey[procKey{pid, start}] }
func (c *Cache) pid(pid uint32) *Proc               { return c.byPid[pid] }
func (c *Cache) size() int                          { return len(c.byKey) }

// put adds or replaces an entry and makes it the one found by its process id. When the cache
// is full, one other entry is given up first.
func (c *Cache) put(p *Proc) {
	if c.max > 0 && len(c.byKey) >= c.max {
		c.evict(p)
	}
	c.byKey[procKey{p.Pid, p.Start}] = p
	c.byPid[p.Pid] = p
}

// drop removes an entry from both maps, from each only if the map still points to this very
// entry: by now the process id may belong to a newer process.
func (c *Cache) drop(p *Proc) {
	k := procKey{p.Pid, p.Start}
	if c.byKey[k] == p {
		delete(c.byKey, k)
	}
	if c.byPid[p.Pid] == p {
		delete(c.byPid, p.Pid)
	}
}

// evict makes room for one entry: an exited process if there is one, otherwise any process
// other than the one being added. Only the second case counts as an eviction (CacheEvictions
// in the heartbeat): giving up an exited process early costs nothing but late attribution.
func (c *Cache) evict(keep *Proc) {
	if len(c.grave) > 0 {
		c.drop(c.grave[0])
		c.grave = c.grave[1:]
		return
	}
	for k, p := range c.byKey {
		if k.pid == keep.Pid && k.start == keep.Start {
			continue
		}
		c.drop(p)
		c.evictions++
		return
	}
}

// exit keeps the entry for a short while: TCP outcomes and late records can still refer to it.
func (c *Cache) exit(p *Proc, now uint64) {
	p.exitedAt = now
	c.grave = append(c.grave, p)
}

// How long an exited process stays known: 10 seconds, in nanoseconds.
const graveNs = 10e9

// reap drops the exited processes whose time is up. now is kernel time. The list is in the
// order of arrival, so the loop stops at the first entry that is still young; an entry the
// sweep added with an old time waits behind younger ones and goes with them.
func (c *Cache) reap(now uint64) {
	i := 0
	for ; i < len(c.grave); i++ {
		p := c.grave[i]
		if now-p.exitedAt < graveNs {
			break
		}
		c.drop(p)
	}
	c.grave = c.grave[i:]
}

// sweep drops entries whose process is gone but whose exit record never arrived (ring buffer
// overflow). Without it a busy host would leak one entry per lost exit. Where the kernel's
// process ids cannot be looked up (procView), nothing is dropped here: the size limit is then
// the only bound, and it evicts exited processes first.
func (c *Cache) sweep(now uint64) int {
	n := 0
	for _, p := range c.byKey {
		if p.exitedAt != 0 {
			continue
		}
		if c.proc.gone(p.Pid) {
			c.exit(p, now-graveNs)
			n++
		}
	}
	c.reap(now)
	return n
}

// unknown builds a placeholder for a process the sensor has no history for. The comm file
// is world readable, so the name is usually still available, if there is a view to read it in.
func (c *Cache) unknown(pid uint32, start uint64, account string) *Proc {
	p := &Proc{Pid: pid, Start: start, Account: account, LoginUID: unsetID, Session: unsetID}
	if b, ok := c.proc.read(pid, "/comm"); ok {
		p.FileName = strings.TrimSpace(string(b))
	}
	c.put(p)
	return p
}
