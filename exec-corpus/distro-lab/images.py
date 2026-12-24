"""images.py: the cloud images run.py boots: name -> (architecture, URL of the image, what fetches its checksum).

Checksums: ("sums", URL of a list, algorithm) or ("json", URL, path of keys) or None where the publisher
has none that can be read by a program. "latest" links move, so a list is fetched together with its image."""
U = "https://cloud-images.ubuntu.com"
D = "https://cloud.debian.org/images/cloud"
A = "https://repo.almalinux.org/almalinux"
S = "https://download.opensuse.org/distribution/leap"
O = "https://yum.oracle.com/templates/OracleLinux"


def ubuntu(code, arch="amd64"):
    return ("x86_64" if arch == "amd64" else "aarch64", f"{U}/{code}/current/{code}-server-cloudimg-{arch}.img", ("sums", f"{U}/{code}/current/SHA256SUMS", "sha256"))


def debian(code, n, arch="amd64"):
    return ("x86_64" if arch == "amd64" else "aarch64", f"{D}/{code}/latest/debian-{n}-genericcloud-{arch}.qcow2", ("sums", f"{D}/{code}/latest/SHA512SUMS", "sha512"))


def alma(n):
    b = f"{A}/{n}/cloud/x86_64/images"
    return ("x86_64", f"{b}/AlmaLinux-{n}-GenericCloud-latest.x86_64.qcow2", ("sums", f"{b}/CHECKSUM", "sha256"))


IMAGES = {
    "ubuntu1804": ubuntu("bionic"), "ubuntu2004": ubuntu("focal"), "ubuntu2204": ubuntu("jammy"),
    "ubuntu2404": ubuntu("noble"), "ubuntu2604": ubuntu("resolute"), "ubuntu2404-arm": ubuntu("noble", "arm64"),
    "debian10": debian("buster", 10), "debian11": debian("bullseye", 11), "debian12": debian("bookworm", 12), "debian13": debian("trixie", 13), "debian12-arm": debian("bookworm", 12, "arm64"),
    "centos7": ("x86_64", "https://cloud.centos.org/centos/7/images/CentOS-7-x86_64-GenericCloud.qcow2", ("sums", "https://cloud.centos.org/centos/7/images/sha256sum.txt", "sha256")),
    "alma8": alma(8), "alma9": alma(9), "alma10": alma(10),
    "rocky9": ("x86_64", "https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud.latest.x86_64.qcow2",
               ("sums", "https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud.latest.x86_64.qcow2.CHECKSUM", "sha256")),
    "oracle9": ("x86_64", f"{O}/OL9/u8/x86_64/OL9U8_x86_64-kvm-b293.qcow2", ("json", f"{O}/ol9-template.json", ("kvm", "sha256"))),
    "al2": ("x86_64", "https://cdn.amazonlinux.com/os-images/2.0.20261223.0/kvm/amzn2-kvm-2.0.20261223.0-x86_64.xfs.gpt.qcow2",
            ("sums", "https://cdn.amazonlinux.com/os-images/2.0.20261223.0/kvm/SHA256SUMS", "sha256")),
    "al2023": ("x86_64", "https://cdn.amazonlinux.com/al2023/os-images/2023.12.20261219.0/kvm/al2023-kvm-2023.12.20261219.0-kernel-6.1-x86_64.xfs.gpt.qcow2",
               ("sums", "https://cdn.amazonlinux.com/al2023/os-images/2023.12.20261219.0/kvm/SHA256SUMS", "sha256")),
    "fedora44": ("x86_64", "https://download.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2",
                 ("sums", "https://download.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images/Fedora-Cloud-44-1.7-x86_64-CHECKSUM", "sha256")),
    "leap156": ("x86_64", f"{S}/15.6/appliances/openSUSE-Leap-15.6-Minimal-VM.x86_64-Cloud.qcow2", ("sums", f"{S}/15.6/appliances/openSUSE-Leap-15.6-Minimal-VM.x86_64-Cloud.qcow2.sha256", "sha256")),
    "leap160": ("x86_64", f"{S}/16.0/appliances/Leap-16.0-Minimal-VM.x86_64-Cloud.qcow2", ("sums", f"{S}/16.0/appliances/Leap-16.0-Minimal-VM.x86_64-Cloud.qcow2.sha256", "sha256")),
    "arch": ("x86_64", "https://geo.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2",
             ("sums", "https://geo.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2.SHA256", "sha256")),
}
