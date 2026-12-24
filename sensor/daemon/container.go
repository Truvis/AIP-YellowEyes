// container.go: which container and which service a process belongs to, read off the name of
// its control group.
//
// Every process is in a control group, and the programs that start containers and services name
// the group after what they started. That makes the path the one thing that tells the two apart
// without asking a container runtime, and it is captured by the kernel programs at the exec, so
// it is right even for a process that ends at once. The usual forms:
//
//	/system.slice/docker-<64 hex>.scope                       Docker with systemd
//	/docker/<64 hex>                                          Docker with cgroupfs
//	/kubepods.slice/.../cri-containerd-<64 hex>.scope         Kubernetes, containerd
//	/kubepods.slice/.../crio-<64 hex>.scope                   Kubernetes, CRI-O
//	/kubepods/besteffort/pod<uid>/<64 hex>                    Kubernetes with cgroupfs
//	/machine.slice/libpod-<64 hex>.scope/container            Podman
//	/lxc.payload.<name>/system.slice/ssh.service              LXC, Incus: the name of the container
//	/machine.slice/machine-<name>.scope, systemd-nspawn@<name>.service    systemd-nspawn
//	/system.slice/nginx.service                               a service
//	/user.slice/user-1000.slice/session-3.scope               a login session
package main

import "strings"

// containerOf returns the id (or, where a runtime uses names, the name) of the container a
// control group belongs to, and the systemd unit the process runs in. Either can be empty. The
// container is the innermost one, and the unit then the one inside it, if the container runs
// systemd itself.
//
// Of several units inside each other it is the outermost: what is below a unit was named by what
// runs in it. A user's own service manager is such a unit (user@1000.service). Its user can call a
// service nginx.service and a group docker-<64 hex>.scope, so that name is the one that stands
// whatever is below it, also beside the id of a container: a user's own container (rootless
// Podman) really is there.
func containerOf(cgroup string) (id, unit string) {
	users := false
	for rest := cgroup; rest != ""; {
		var c string
		c, rest, _ = strings.Cut(rest, "/")
		if v := containerID(c); v != "" {
			id = v
			if !users {
				unit = ""
			}
			continue
		}
		if unit == "" && (strings.HasSuffix(c, ".service") || strings.HasSuffix(c, ".scope")) {
			unit = c
			users = strings.HasPrefix(c, "user@")
		}
	}
	return id, unit
}

// containerID looks at one component of the path.
func containerID(c string) string {
	name := strings.TrimSuffix(c, ".scope")
	// 64 hex digits at the end, by themselves or behind the runtime's prefix.
	if n := len(name); n >= 64 && isHex(name[n-64:]) && (n == 64 || name[n-65] == '-') {
		return name[n-64:]
	}
	if v, ok := strings.CutPrefix(name, "lxc.payload."); ok {
		return v
	}
	if name != c { // a scope
		if v, ok := strings.CutPrefix(name, "machine-"); ok {
			return v
		}
	}
	if v, ok := strings.CutPrefix(c, "systemd-nspawn@"); ok {
		return strings.TrimSuffix(v, ".service")
	}
	return ""
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
