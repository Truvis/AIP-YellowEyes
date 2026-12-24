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
 * Two conditions are the host's: auditing has to be enabled (auditd or systemd-journald do that
 * when they start; "auditctl -s" shows it), and this process has to be in the host's first
 * network namespace, because the kernel sends to that one only. When no message ever arrives the
 * daemon falls back on session ids: see logon.go.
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

/* The message types that are passed on. 1006 (AUDIT_LOGIN) is the kernel's own word that a
 * session id was given out. From 1100 on: what user space programs report about users. The two
 * credential types (1103, 1104, 1110) repeat what the session messages say, and 1107, 1111 to
 * 1130 other than 1112 and 1123 are not about users. */
static int wanted_type(unsigned t)
{
    switch (t) {
    case 1006:             /* LOGIN */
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
    return 0;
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
        if (!wanted_type(type) || len > sizeof(out) - 4)
            continue;
        memcpy(out, &type, 4);
        memcpy(out + 4, buf + sizeof(*h), len);
        out_frame(YE_FR_AUDIT, out, 4 + len);
    }
    return lost;
}
