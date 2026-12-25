// SPDX-License-Identifier: GPL-2.0
/* audit.c: the logon module. It listens to the messages user space programs send to the kernel's
 * audit system: PAM reports every authentication and every session, sshd, login and sudo add
 * their own, and the account tools (useradd, passwd, groupadd) report what they changed.
 *
 * Nothing about the host's audit set-up is changed. The kernel copies every audit message to a
 * multicast group that any number of readers can join (Linux 3.16, CAP_AUDIT_READ); auditd, if it
 * runs, keeps getting its own copy, and no audit rule is needed: these messages are not the
 * result of rules. No rule is ever added here, because rules are where the cost of auditd is.
 *
 * Two conditions are the host's: auditing has to be enabled (auditd does that when it starts,
 * systemd-journald does on some distributions; "auditctl -s" shows it), and this process has to be
 * in the host's first network namespace, because the kernel sends to that one only. The first one
 * does not hold on a plain Debian or Ubuntu, so where BPF programs run, one of them (ye_audit)
 * reads what user space sends before the kernel decides, and only the kernel's own message (LOGIN)
 * is taken from here. Without either the daemon falls back on session ids: see logon.go.
 *
 * The text of a message is not interpreted here. The daemon does that, without privileges. */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/netlink.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "ye-kern.h"

/* The multicast group (AUDIT_NLGRP_READLOG); an older header does not have the name. */
#define READLOG 1

int audit_open(char *why, size_t n)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_AUDIT);
    int group = READLOG, room = 1 << 20;
    struct sockaddr_nl a = { .nl_family = AF_NETLINK };

    struct utsname un;
    int major = 0, minor = 0;

    /* An older kernel lets one join the group and never sends anything to it. */
    if (!uname(&un) && sscanf(un.release, "%d.%d", &major, &minor) == 2 && (major < 3 || (major == 3 && minor < 16))) {
        if (fd >= 0)
            close(fd);
        snprintf(why, n, "this kernel passes audit messages to auditd only (others can listen from Linux 3.16 on)");
        return -1;
    }
    if (fd < 0) {
        snprintf(why, n, "no audit socket: %s", errno == EPROTONOSUPPORT ? "the kernel has no audit support" : strerror(errno));
        return -1;
    }
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &room, sizeof(room)); /* best effort: the kernel caps it at net.core.rmem_max */
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) || setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &group, sizeof(group))) {
        snprintf(why, n, "cannot listen to audit messages: %s", errno == EPERM ? "CAP_AUDIT_READ is missing" : strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

/* The message types that are passed on.
 * From 1100 to 1199: what programs report (ye_audit_type() in bpf/yelloweye.bpf.c has the same list): about users,
 * and what systemd says about its services. The two credential types (1103, 1104, 1110) repeat what the
 * session messages say, and the others there are not about users.
 * The rest are messages of the kernel itself, none of which needs a rule: that a session id was given out, that
 * somebody changed the audit rules, that a security module refused something or was changed, that the
 * firewall got new rules, that a network card listens to everything. Some of them exist only while
 * auditing is switched on (1305, 1325, 1700), the others are sent at any time. */
int from_kernel(unsigned t)
{
    switch (t) {
    case 1006:             /* LOGIN */
    case 1305:             /* CONFIG_CHANGE: a rule, the switch, the process id of auditd */
    case 1325:             /* NETFILTER_CFG */
    case 1326:             /* SECCOMP: a filter ended a process or was told to log */
    case 1400:             /* AVC: SELinux and AppArmor */
    case 1403: case 1404: case 1405:             /* MAC_POLICY_LOAD, MAC_STATUS, MAC_CONFIG_CHANGE */
    case 1700:             /* ANOM_PROMISCUOUS */
        return 1;
    }
    return 0;
}

static int wanted_type(unsigned t)
{
    switch (t) {
    case 1107:             /* USER_AVC: SELinux, asked by a program (systemd, D-Bus) */
    case 1130: case 1131:  /* SERVICE_START, SERVICE_STOP */
    case 1100: case 1101:  /* USER_AUTH, USER_ACCT */
    case 1102:             /* USER_MGMT */
    case 1105: case 1106:  /* USER_START, USER_END */
    case 1108:             /* USER_CHAUTHTOK: a password changed */
    case 1109:             /* USER_ERR */
    case 1112: case 1113:  /* USER_LOGIN, USER_LOGOUT */
    case 1114: case 1115: case 1116: case 1117:  /* ADD_USER, DEL_USER, ADD_GROUP, DEL_GROUP */
    case 1123:             /* USER_CMD: sudo's own record of a command */
    case 1132: case 1133:  /* GRP_MGMT, GRP_CHAUTHTOK */
        return 1;
    }
    return from_kernel(t);
}

/* How many messages of the kernel's own are passed on in a second, of each type. Anybody can make a security
 * module or a filter of their own refuse something as often as they like, and neither logons nor a change of the
 * policy must wait behind that. The rest is counted. LOGIN is not
 * limited: it takes privilege, and the daemon follows sessions by it. */
#define HELD_AFTER 500
#define HELD_TYPES 16
unsigned long long audit_held;
int too_many(unsigned t)
{
    static __u64 since;
    static struct { unsigned type, seen; } per[HELD_TYPES];    /* more places than from_kernel() has types */
    __u64 now;
    int i = 0;

    if (t == 1006 || !from_kernel(t))
        return 0;
    now = now_ms();
    if (now - since >= 1000) {
        since = now;
        memset(per, 0, sizeof(per));
    }
    while (i < HELD_TYPES - 1 && per[i].type && per[i].type != t)
        i++;
    per[i].type = t;
    if (++per[i].seen <= HELD_AFTER)
        return 0;
    audit_held++;
    return 1;
}

int audit_from_program;
unsigned long long audit_program_since;

/* Did ye_audit see this message? Its text begins with the time the kernel took it, "audit(SECONDS.MILLIS:SERIAL): ".
 * One without a time is taken for a copy. */
static int is_copy(const char *text, size_t len)
{
    char head[40];
    unsigned long long s, ms;

    if (!audit_from_program)
        return 0;
    len = len < sizeof(head) ? len : sizeof(head) - 1;
    memcpy(head, text, len);
    head[len] = 0;
    return sscanf(head, "audit(%llu.%3llu:", &s, &ms) != 2 || s * 1000 + ms >= audit_program_since;
}

unsigned audit_read(int fd)
{
    static char buf[sizeof(struct nlmsghdr) + 9000];  /* the kernel's largest message is 8970 bytes */
    static char out[4 + 9000];
    unsigned lost = 0;

    for (int i = 0; i < 1000; i++) {                  /* at most this many in a row: the ring waits meanwhile */
        struct sockaddr_nl from = {};
        socklen_t fl = sizeof(from);
        ssize_t r = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);

        if (r < 0) {
            if (errno == EINTR)
                continue;
            if (errno == ENOBUFS) {                   /* the socket's buffer was full: messages are gone */
                lost++;
                continue;
            }
            break;
        }
        /* Only the kernel (port 0) speaks for the audit system. The header's length field is of
         * two kinds in the wild: with and without the header itself. What was received is what counts. */
        if (from.nl_pid || r < (ssize_t)sizeof(struct nlmsghdr))
            continue;
        const struct nlmsghdr *h = (const void *)buf;
        size_t len = (size_t)r - sizeof(*h);
        __u32 type = h->nlmsg_type;
        if (!wanted_type(type) || len > sizeof(out) - 4 || (!from_kernel(type) && is_copy(buf + sizeof(*h), len)) || too_many(type))
            continue;
        memcpy(out, &type, 4);
        memcpy(out + 4, buf + sizeof(*h), len);
        out_frame(YE_FR_AUDIT, out, 4 + len);
    }
    return lost;
}
