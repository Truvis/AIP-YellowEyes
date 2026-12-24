"""audit-on.py: what "auditctl -e 1" does, for a guest without auditctl: AUDIT_SET with the member "enabled"."""
import socket
import struct
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9)
s.settimeout(5)
body = struct.pack("=10I", 1, 1, *[0] * 8)         # struct audit_status: mask AUDIT_STATUS_ENABLED, enabled 1
s.sendto(struct.pack("=IHHII", 16 + len(body), 1001, 5, 1, 0) + body, (0, 0))     # NLM_F_REQUEST | NLM_F_ACK
print("auditing on, answer", struct.unpack("=i", s.recv(4096)[16:20])[0])
