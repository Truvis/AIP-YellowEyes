# Yelloweye on Kubernetes

One sensor on every node, as a DaemonSet, and a second DaemonSet that sends the events on. Each event has the `ContainerId` that Kubernetes shows for the container, and the events of the node itself are in there too.

Where you can install packages on the nodes, the [service](../INSTALL.md) is the better way: it starts with the node and not with the cluster, and nobody with rights in the cluster can take it away. This here is for nodes that only the cluster can change.

**What you need:** nodes with Linux 5.8 or later and BTF (every current node image has it; [the list](../README.md#kernel-support)), a registry of your own, and the right to make a namespace whose pods may be privileged. `containerd` and CRI-O both let a container with `CAP_BPF` load BPF programs under their default seccomp profile.

## Set it up

No images are published. Build them from a checkout you trust, with this kit in a directory `yelloweye` and your own files next to it:

```bash
git clone https://github.com/Truvis/AIP-YellowEyes yelloweye
(cd yelloweye/sensor/bin && sha256sum -c SHA256SUMS && cd aarch64 && sha256sum -c SHA256SUMS)
docker buildx build -f yelloweye/kubernetes/Dockerfile --target sensor --platform linux/amd64,linux/arm64 -t registry.example.com/yelloweye:0.9.0 --push yelloweye
docker buildx build -f yelloweye/kubernetes/Dockerfile --target ship --platform linux/amd64,linux/arm64 -t registry.example.com/yelloweye-ship:0.9.0 --push yelloweye
```

The second image is for sending the events on. `setup.sh` writes its configuration for any of the [destinations](../shipping/README.md#destinations), here a collector that takes HTTP. `--name node` has to stay: the deployment expects its files under that name. A secret does not get into the file, so any word does for it here. (`TLS_CA_FILE`, for a certificate authority of your own, takes the file here and becomes an entry of the same name in the Secret.)

```bash
yelloweye/shipping/setup.sh --print http --name node --set HTTP_URL=https://collector.example.com/yelloweye --set HTTP_AUTH_VALUE=from-the-secret > ship.yaml
```

Then `kustomization.yaml`:

```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: yelloweye
resources:
  - yelloweye/kubernetes/sensor
  - yelloweye/kubernetes/ship
images:
  - {name: yelloweye, newName: registry.example.com/yelloweye, newTag: 0.9.0}
  - {name: yelloweye-ship, newName: registry.example.com/yelloweye-ship, newTag: 0.9.0}
configMapGenerator:
  - {name: yelloweye-ship, files: [ship.yaml]}
```

The secret goes straight into the cluster. Its entries have the names that `setup.sh --show http` marks with "(secret)"; the file `auth` has the value and nothing else:

```bash
kubectl apply -f yelloweye/kubernetes/sensor/namespace.yaml
kubectl -n yelloweye create secret generic yelloweye-ship --from-file=HTTP_AUTH_VALUE=auth
kubectl apply -k .
kubectl -n yelloweye rollout status daemonset/yelloweye
```

A destination that needs no secret needs no Secret. Without the shipper, for example because an agent on the nodes reads `/var/log/yelloweye` already, leave out the three lines about `ship`.

## Look whether it works

```bash
kubectl -n yelloweye get pods -o wide
kubectl -n yelloweye logs daemonset/yelloweye
kubectl -n yelloweye logs daemonset/yelloweye-ship
```

The line `started:` says what is on, and one with `DEGRADED` what this node's kernel cannot do. A pod becomes `Ready` when both halves of the sensor work. (After a container was started again, Kubernetes 1.35 and later can show it as ready some seconds before that.) After that the [heartbeat](../README.md#example-events) in your SIEM is what to watch: one a minute from every node, with `PidNamespace` = `host`. A node without heartbeats has no sensor, whatever the cluster says.

To find the pod for an event:

```bash
kubectl get pods -A -o json | jq -r --arg id "$CONTAINER_ID" '.items[] | select(any(.status.containerStatuses[]?, .status.initContainerStatuses[]?; .containerID // "" | endswith($id))) | .metadata.namespace + "/" + .metadata.name'
```

The events do not have the names of pods: the sensor does not talk to the cluster, and what has ended is no longer in it. To have them in the SIEM, collect the list of the pods there as well, such as `KubePodInventory` of Azure Monitor, and join on the container's ID.

## What runs, and with what rights

| | Sensor | Shipper |
|---|---|---|
| Image | Two static programs, no shell, no library | Vector's own image (Debian) with [`run.sh`](../shipping/run.sh) |
| Account | uid 0, because Kubernetes gives capabilities to nobody else | uid 10001 |
| Capabilities | `BPF`, `PERFMON`, `AUDIT_READ`. Given up once the kernel programs are loaded | None. An init container that makes one directory has `CHOWN` and `FOWNER` |
| Of the node | PID and network namespace; `/var/log/yelloweye`; `/etc/passwd`, `/etc/group`, `/etc/machine-id` to read | `/var/log/yelloweye` to read, `/var/lib/yelloweye-ship` |
| Network | Opens no port, makes no connection | Makes connections; a NetworkPolicy lets none in |
| Of the cluster | An account without rights, and no token | The same |
| Both | No privilege escalation, a root file system that cannot be written, the default seccomp profile, every node (all taints tolerated), a PriorityClass of their own | |

- **Who can stop it.** Anybody who may delete pods in the namespace `yelloweye`, edit the DaemonSet or taint and drain nodes. Give those rights to few, and have the SIEM tell you when a heartbeat is missing ([`sensor-silence.kql`](../sentinel/queries/sensor-silence.kql)).
- **Who can hide from it.** Nobody by being in a container. Whoever is root on the node can do what [root can do anywhere](../README.md#known-gaps).
- **A sensor that hangs** is replaced: it notes down once a second that both of its halves work, and a probe looks every 30 seconds ([`--alive-file`](../README.md#options)).

## Change something

The settings of the sensor are in [`sensor/yelloweyed.json`](sensor/yelloweyed.json): everything on, without what the container runtime writes for itself, and at most 2 GB of events on a node. For settings of your own, put a copy of the file next to your `kustomization.yaml` and add a line under `configMapGenerator`:

```yaml
  - {name: yelloweye-config, behavior: replace, files: [yelloweyed.json]}
```

`kubectl apply -k .` then restarts the sensors a tenth of the nodes at a time. Check the file first, with the sensor of the kit: `yelloweye/sensor/bin/yelloweyed --config yelloweyed.json --check-config`. With a mistake in it the first pods do not start, and the others keep running with what they have.

- **Nodes with SELinux enforcing** (RHEL, OpenShift): take the `#` away in front of `seLinuxOptions` in both `daemonset.yaml`. The usual type of a container may not load BPF programs and not write to the node's `/var/log`. OpenShift wants the `privileged` SecurityContextConstraints for the two accounts besides.
- **An agent instead of this shipper** runs as gid 10001, or gets it under `supplementalGroups`: the files have mode 0640 and belong to that group.
- **Nodes before Linux 5.11** count the kernel programs against the limit for locked memory, and Kubernetes has no setting for it. It has to be raised in the service of the container runtime.

## Remove it

```bash
kubectl delete -k .
```

The events stay on the nodes, in `/var/log/yelloweye`, and how far they have been sent in `/var/lib/yelloweye-ship`.

## What does not work in a pod

- **Hashes of programs.** The sensor sees the node's processes and not its files, so `SHA256` is empty. As a service it has those of the programs it may read.
- **Names of accounts made later.** `/etc/passwd` is replaced and not written to when an account is added, and the pod keeps the old one. Until it is started again the events have the account's number in the place of its name.
- **What happens before the pod runs**, from the node's start on. Programs that are running by then are reported as such (`Snapshot`).
- **Nodes that are not yours.** EKS on Fargate has [no DaemonSets](https://docs.aws.amazon.com/eks/latest/userguide/fargate.html), and GKE Autopilot [refuses](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/autopilot-security) a pod that writes to the node.

## What was tested, and what was not

[`kubernetes.py`](../exec-corpus/telemetry/kubernetes.py) starts a node of Kubernetes (k3s) directly on a host, builds the images and does what this page says: the commands and the files are taken from here. It looks at the rights of the running processes, at the events of a pod, of `kubectl exec` and of the node, as they arrive at a collector that wants the word from the Secret, at a sensor whose loader is stopped, at a shipper whose pod is deleted, at a change of the settings, and at the end. Every event had arrived, once. It runs on GitHub for every change, with Kubernetes 1.34 and 1.37.

**Not tested:** more than one node; nodes with SELinux enforcing, so neither `spc_t` nor OpenShift; CRI-O (that its default seccomp profile lets `bpf` through is from its source); the images of cloud providers; arm64 nodes (the image is built for them, and the sensor itself ran on arm64).
