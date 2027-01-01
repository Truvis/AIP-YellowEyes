# Sending the events on

The sensor has no network. It writes files, and something else carries them away. This directory holds that something else for 15 kinds of destination, and configurations for the agents you may have already.

```text
yelloweyed ──► /var/log/yelloweye/events-YYYYMMDDHH.json ──┬─► Azure Monitor Agent ──────────► Microsoft Sentinel   (sentinel/)
  no network, no                one JSON object per line    ├─► setup.sh: a shipper per place ─► SIEM, bucket, Kafka, share
  capabilities left                                         └─► your own agent (agents/) ──────► wherever it sends
```

- [Which way](#which-way)
- [Set one up](#set-one-up)
- [Destinations](#destinations): [S3](#amazon-s3-and-stores-like-it) · [Azure Blob](#azure-blob-storage) · [Google Cloud Storage](#google-cloud-storage) · [Kafka and Event Hubs](#kafka-and-azure-event-hubs) · [a directory](#a-directory-or-a-share) · [Sentinel without AMA](#microsoft-sentinel-without-ama) · [Splunk](#splunk) · [Elastic](#elastic) · [OpenSearch](#opensearch) · [LogScale and Falcon Next-Gen SIEM](#crowdstrike-falcon-logscale-and-next-gen-siem) · [Google SecOps](#google-security-operations-chronicle) · [Loki](#grafana-loki) · [Datadog](#datadog) · [syslog: QRadar, ArcSight, Graylog](#syslog-qradar-arcsight-graylog) · [any HTTP collector: Cribl, Sumo Logic, Panther, Logstash](#any-http-collector)
- [From a bucket into a SIEM](#from-a-bucket-into-a-siem)
- [What you can count on](#what-you-can-count-on)
- [Running it](#running-it)
- [An agent you already have](#an-agent-you-already-have)
- The other end: [setting up the SIEM or the log server](RECEIVERS.md)
- [One host that sends for others](#one-host-that-sends-for-others)
- [Without systemd, in a container, with your own Vector](#without-systemd-in-a-container-with-your-own-vector)
- [What was tested, and against what](#what-was-tested-and-against-what)

## Which way

| You have | Use |
|---|---|
| Microsoft Sentinel, hosts in Azure or connected with Azure Arc | Azure Monitor Agent: [`DEPLOY-AND-TEST.md`](../DEPLOY-AND-TEST.md). Nothing of this directory |
| Microsoft Sentinel, hosts that cannot have that agent | `setup.sh sentinel` |
| Another SIEM | `setup.sh` with its name. Every host sends by itself |
| Many hosts, one place to pay for and to search later | `setup.sh s3` (or `azure-blob`, `gcs`), then [the SIEM reads the bucket](#from-a-bucket-into-a-siem) |
| Several consumers | `setup.sh kafka`, or two destinations side by side: each is a service of its own |
| Fluent Bit, Filebeat, the OpenTelemetry Collector, rsyslog or a Splunk forwarder on every host | [`agents/`](#an-agent-you-already-have) |
| Hosts that may only reach one machine | [One host that sends for others](#one-host-that-sends-for-others) |

**Which format.** The files are in the Defender format unless you change that. For Elastic, OpenSearch and anything built on the Elastic Common Schema, put `"output": {"files": {"format": "ecs"}}` into `/etc/yelloweye/yelloweyed.json`. Every destination takes both.

## Set one up

**You need** the sensor on the host ([`INSTALL.md`](../INSTALL.md)), root, systemd 219 or newer, about 160 MB of disk in `/usr/local`, about 60 MB of memory (the unit stops it at 512), and a way to the destination. The first time also to `packages.timber.io`, or the archive put next to `setup.sh` (see [Running it](#running-it)).

With the sensor in one line:

```bash
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-YellowEyes/main/get.sh | sudo bash -s -- \
  --ship s3 --set S3_BUCKET=my-logs --set S3_REGION=eu-central-1
```

Or afterwards, on a host that has the sensor:

```bash
cd /opt/yelloweye/shipping
sudo ./setup.sh --list                      # the destinations
sudo ./setup.sh --show splunk               # the settings of one
sudo ./setup.sh splunk --set SPLUNK_HEC_URL=https://splunk.example.com:8088
```

A setting that is missing is asked for when there is a terminal; a secret is not shown. In a script, put secrets into a file only root can read, because every user of a host can read a command line while it runs:

```bash
sudo install -m 0600 /dev/null /root/splunk.env
sudo tee /root/splunk.env >/dev/null <<'END'
SPLUNK_HEC_URL=https://splunk.example.com:8088
SPLUNK_HEC_TOKEN=00000000-0000-0000-0000-000000000000
END
sudo ./setup.sh splunk --env-file /root/splunk.env && sudo rm /root/splunk.env
```

It says how it went (from a test with an HTTP collector):

```text
ship: vector: 0.60.0 installed in /usr/local/libexec/yelloweye-ship, checksum matches
ship: yelloweye-ship@http runs: from /var/log/yelloweye to Any collector that takes JSON lines over HTTP: Cribl, Sumo Logic, Panther, Logstash, Fluentd, Vector
ship: delivered: the destination has confirmed the first 259286 bytes of events
```

When the destination confirms nothing within 45 seconds, `setup.sh` shows what it answered and ends with exit code 3. The shipper stays and keeps trying. (For a bucket, where the first object takes five minutes, it looks for complaints for 15 seconds.) Exit code 1 means that nothing was set up. `get.sh` ends with 4 then, because the sensor is installed.

"Delivered" is the destination's answer, not a guess: the shipper's position in the files moves only when it has confirmed them. The program that does the work is [Vector](https://vector.dev) (MPL-2.0), one static file. `setup.sh` takes the one of the host if it is 0.60 or newer, and otherwise fetches 0.60.0 and compares it with the checksum written in the script. It runs under an account of its own, `yelloweye-ship`, that can read the event files and write its own directory, and nothing else.

## Destinations

What has to be there **before** is said in short for each destination; [`RECEIVERS.md`](RECEIVERS.md) has the steps in the SIEM itself for Splunk, LogScale, Google SecOps, QRadar, ArcSight, Graylog, OpenSearch, Logstash, Cribl, Panther and Sumo Logic, and the configuration of a central rsyslog or syslog-ng.

Below, `D` stands for `sudo /opt/yelloweye/shipping/setup.sh`. Every destination reached over HTTP also takes `HTTPS_PROXY=http://proxy.example.com:3128`. What signs in there goes through it as well, except for the address inside the machine at which a cloud gives it its role.

### Amazon S3, and stores like it

**Before:** a bucket, and the right to write into it. [`consumers/s3-writer-policy.json`](consumers/s3-writer-policy.json) is the whole policy: `s3:PutObject` below the prefix, and `s3:ListBucket` for the look at the bucket that Vector takes at its start (without it there is an error in the journal and it goes on). A host that has been taken over can then neither read nor delete what others wrote. Versioning or Object Lock on the bucket keeps it from overwriting.

```bash
D s3 --set S3_BUCKET=my-logs --set S3_REGION=eu-central-1                    # EC2, ECS: the role of the instance
D s3 --env-file /root/s3.env                                                 # elsewhere: with AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY
D s3 --set S3_BUCKET=logs --set S3_ENDPOINT=https://minio.example.com:9000   # MinIO, R2, Wasabi, Ceph: with the keys as above
```

An object holds five minutes of events (`S3_BATCH_SECONDS`), or about 5 MB of them before compression, which is some 7,000: that is where `S3_BATCH_BYTES=10000000` ends one, because Vector counts what an event takes in its memory. They are gzipped JSON lines. When a lot is waiting, after an outage or on the first day, it goes out in objects of 1,000 events first, so that the shipper does not need more memory than it may have: 220 MB and 2.1 GB of event files from 72 hours took it 70 to 130 MB of memory (without this 830 MB, and more than the unit allows). The place of an object says when the events happened:

```text
s3://my-logs/yelloweye/dt=2026-12-24/hour=11/web-01-20261224T110512Z-0b7f3c52-6f0e-4e0e-9a55-0d6b3f6d1c11.json.gz
```

Encryption with a key of your own is `S3_KMS_KEY_ID` (the writer then also needs `kms:GenerateDataKey` on it).

### Azure Blob Storage

**Before:** a storage account with a container, and a connection string. Use one with a shared access signature that may only create and write blobs, not one with the account's key.

```bash
D azure-blob --set AZURE_CONTAINER=logs --env-file /root/blob.env      # AZURE_CONNECTION_STRING='BlobEndpoint=https://...;SharedAccessSignature=...'
```

The names are those of S3, ending in `.log.gz`.

### Google Cloud Storage

**Before:** a bucket, and for the account of the instance (or a service account with a key file) the role `roles/storage.objectCreator` on it; `roles/storage.legacyBucketReader` as well keeps Vector's look at the bucket at the start from failing.

```bash
D gcs --set GCS_BUCKET=my-logs                                                      # on Google Cloud
D gcs --set GCS_BUCKET=my-logs --set GCP_CREDENTIALS_FILE=/root/writer.json         # elsewhere
```

### Kafka and Azure Event Hubs

**Before:** a topic, and an account that may write to it. The key of a record is the host's name, so the events of a host stay in order.

```bash
D kafka --set KAFKA_BROKERS=kafka1.example.com:9093,kafka2.example.com:9093 --set KAFKA_TLS=true \
        --set KAFKA_SASL_MECHANISM=SCRAM-SHA-512 --set KAFKA_USER=yelloweye --env-file /root/kafka.env      # KAFKA_PASSWORD
```

Event Hubs speaks the same protocol on port 9093, with TLS and SASL PLAIN; the user is the word `$ConnectionString` and the password is the connection string ([Microsoft](https://learn.microsoft.com/en-us/azure/event-hubs/apache-kafka-configurations)). It is not in the Basic tier.

```bash
D kafka --set KAFKA_BROKERS=my-namespace.servicebus.windows.net:9093 --set KAFKA_TOPIC=yelloweye --set KAFKA_TLS=true \
        --set KAFKA_SASL_MECHANISM=PLAIN --set 'KAFKA_USER=$ConnectionString' --env-file /root/eventhubs.env   # KAFKA_PASSWORD=Endpoint=sb://...
```

### A directory or a share

For an NFS or SMB share, a disk that is carried over an air gap, or a tool that collects from a directory. **Before:** the directory, and the right for the account `yelloweye-ship` to write into it. It cannot be below `/home`, `/root`, `/run/user`, `/tmp` or `/var/tmp`, which the service does not see. A share has to be mounted when you set it up. When it is not mounted later, after a start of the host for example, the shipper waits for it and does not write into the empty directory in its place.

```bash
sudo install -d -g yelloweye-ship -m 2770 /srv/staging      # the account is there after the first run of setup.sh
D file --set FILE_DIR=/srv/staging                           # /srv/staging/dt=2026-12-24/hour=11/web-01.json
```

### Microsoft Sentinel without AMA

The [Logs Ingestion API](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-ingestion-api-overview), into the same table, through the same data collection rule (and its transform) as the agent. **Before:** deploy the kit's Sentinel side ([`DEPLOY-AND-TEST.md`](../DEPLOY-AND-TEST.md)), a data collection endpoint linked to the rule (or a rule of `kind: Direct`, which has an address of its own), and the role *Monitoring Metrics Publisher* on the rule for the virtual machine's managed identity or for an application. A new role can take half an hour to work; until then the answer is 403, and the shipper keeps trying.

```bash
D sentinel --set SENTINEL_ENDPOINT=https://NAME.REGION-1.ingest.monitor.azure.com --set SENTINEL_DCR_ID=dcr-0f3c...     # managed identity
D sentinel --env-file /root/sentinel.env     # an application: also AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET
```

### Splunk

**Before:** a token of the HTTP Event Collector, an index it may write to, and [`agents/splunk/props.conf`](agents/splunk/props.conf) on the indexers and search heads, which defines the source type `yelloweye:json`.

```bash
D splunk --env-file /root/splunk.env --set SPLUNK_INDEX=linux
```

```text
index=linux sourcetype="yelloweye:json" ActionType=LogonFailed | stats count by RemoteIP, AccountName, DeviceName
```

### Elastic

**Before:** the index template, and an API key or an account that may write to the data stream `logs-yelloweye-default` (privileges `auto_configure` and `create_doc`). It needs no privilege on the cluster: the shipper asks neither for its version nor for its health.

```bash
curl -u elastic -H 'Content-Type: application/json' -X PUT https://elastic.example.com:9200/_index_template/yelloweye \
  --data-binary @/opt/yelloweye/shipping/consumers/elastic-index-template.json
D elastic --set ELASTIC_URL=https://elastic.example.com:9200 --env-file /root/elastic.env      # ELASTIC_API_KEY, the "encoded" form
```

With `"format": "ecs"` the events are in the fields Elastic's own rules look at (`event.action`, `process.executable`, `source.ip`). In the Defender format they keep their names, and `AdditionalFields` becomes an object, of the type `flattened`. (With an Enterprise licence Elasticsearch rebuilds what it shows from its index: in there numbers come back as text, lists sorted, and empty objects not at all. Searching is the same.) **Look into the failure store too**: Elasticsearch 9 answers "stored" for a document that does not fit the mapping and puts it aside, and no shipper can see that. `GET logs-yelloweye-default::failures/_count` has to be 0.

### OpenSearch

The same with [`consumers/opensearch-index-template.json`](consumers/opensearch-index-template.json), into daily indexes `yelloweye-2026.12.24`. Amazon's service signs requests with the role of the instance:

```bash
D opensearch --set OPENSEARCH_URL=https://search-logs.eu-central-1.es.amazonaws.com --set OPENSEARCH_AWS_REGION=eu-central-1
```

### CrowdStrike Falcon LogScale and Next-Gen SIEM

Both take the protocol of Splunk's collector. **Before:** an ingest token of the repository (LogScale), or an *HEC / HTTP Event Connector* and its API key (Next-Gen SIEM). LogScale chooses the parser by the source type ([CrowdStrike](https://library.humio.com/logscale-api/log-shippers-hec.html)); the built-in `json` is the default here.

```bash
D logscale --set LOGSCALE_URL=https://cloud.community.humio.com --env-file /root/logscale.env      # LOGSCALE_TOKEN
```

### Google Security Operations (Chronicle)

**Before:** the customer ID, the key file of the ingestion service account, and a log type. There is no ready one for Yelloweye: make a custom log type in the console and give it the parser in [`receivers/secops-parser.conf`](receivers/secops-parser.conf) ([the steps](RECEIVERS.md#google-secops)).

```bash
D secops --set SECOPS_CUSTOMER_ID=01234567-89ab-cdef-0123-456789abcdef --set SECOPS_LOG_TYPE=YELLOWEYE_CUSTOM --set GCP_CREDENTIALS_FILE=/root/ingestion.json
```

Regions other than the US have another `SECOPS_ENDPOINT`, such as `https://europe-malachiteingestion-pa.googleapis.com`.

### Grafana Loki

Three labels with few values (`job`, `host`, `action`); everything else stays in the line.

```bash
D loki --set LOKI_URL=https://loki.example.com:3100
```

```text
{job="yelloweye", action="ProcessCreated"} | json | FolderPath =~ "/(tmp|dev/shm)/.*"
```

**Late events have one label more,** `late`, with the day and the hour they are from (`24-10`). Loki refuses an entry that is more than an hour behind the newest one of its stream, so after an outage of hours most of what was waiting would be lost. In a stream for each hour nothing can be that far behind. Events that are sent within half an hour do not have it, and no query has to know of it: `{job="yelloweye"}` finds both. While a fleet catches up after days there are many such streams for a while; when Loki answers that there are too many (`max_global_streams_per_user`, 5,000 by default), the shipper waits and goes on. Loki takes nothing that is more than a week old (`reject_old_samples_max_age`).

Events that arrive hours late, after an outage, are not in the results at once: Loki searches its memory for the last two to three hours only, and older events from the moment it has written them to its store. By default that is after 30 minutes without news for a stream, or two hours at the latest (`chunk_idle_period`, `max_chunk_age`).

### Datadog

```bash
D datadog --set DATADOG_SITE=datadoghq.eu --env-file /root/datadog.env      # DATADOG_API_KEY
```

### Syslog: QRadar, ArcSight, Graylog

RFC 5424 with the JSON object as the message, one in a line, over TLS. What to set up there: [QRadar](RECEIVERS.md#ibm-qradar), [ArcSight](RECEIVERS.md#arcsight), [Graylog](RECEIVERS.md#graylog), [a central rsyslog or syslog-ng](RECEIVERS.md#a-central-syslog-server).

```bash
D syslog --set SYSLOG_ADDRESS=siem.example.com:6514 --set TLS_CA_FILE=/root/siem-ca.pem
```

Without TLS the sensor can do it alone, with less to install (`"options": {"syslog": "tcp:..."}`, see [the main README](../README.md#example-also-send-to-syslog-rsyslog-on-its-own-socket)), but then it needs a hole in its network sandbox. Two limits of the protocol, whoever sends: there is no answer per message, so what was under way when a receiver died is lost, and receivers cut long messages. Set theirs to 64 KB or more: events with long command lines go beyond 8 KB.

### Any HTTP collector

A POST with JSON lines, gzipped, and one header for the secret. That is what [Cribl Stream](RECEIVERS.md#cribl-stream), [Sumo Logic](RECEIVERS.md#sumo-logic), [Panther](RECEIVERS.md#panther), [Logstash](RECEIVERS.md#logstash), Fluentd and another Vector take.

```bash
D http --set HTTP_URL=https://collector.example.com/yelloweye --env-file /root/http.env      # HTTP_AUTH_VALUE=Bearer 1234
```

Where a collector takes requests up to a certain size only, `--set HTTP_BATCH_BYTES=1000000` keeps all of them below it, counted before compression. Panther and Sumo Logic have such a limit, 1 MB. Without the setting a request can have some 5 MB when a lot is waiting.

## From a bucket into a SIEM

What the shipper writes to S3, Blob Storage or Cloud Storage is gzipped JSON lines under `dt=/hour=` directories, which every one of these can read:

| Reader | How | From the vendor |
|---|---|---|
| Amazon Athena | [`consumers/athena.sql`](consumers/athena.sql): one statement makes the table, without a crawler | [partition projection](https://docs.aws.amazon.com/athena/latest/ug/partition-projection.html) |
| DuckDB, on a laptop | [`consumers/duckdb.sql`](consumers/duckdb.sql) | |
| Splunk | Add-on for AWS, *SQS-based S3* input, decoder *CustomLogs*, source type `yelloweye:json` | [Splunk](https://splunk.github.io/splunk-add-on-for-amazon-web-services/SQS-basedS3/) |
| Elastic | The *Custom AWS Logs* integration, or Filebeat's `aws-s3` input, with an SQS queue | [Elastic](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-aws-s3) |
| Microsoft Sentinel | A connector of the Codeless Connector Framework for Azure Storage, into the kit's data collection rule | [Microsoft](https://learn.microsoft.com/en-us/azure/sentinel/data-connection-rules-reference-azure-storage) |
| Google SecOps | A feed, source type *Amazon SQS (V2)*, *Amazon S3 (V2)*, *Google Cloud Storage* or *Azure Blob Storage* | [Google](https://docs.cloud.google.com/chronicle/docs/administration/feed-management) |

Of these, `duckdb.sql` was run over what the shipper wrote, and `athena.sql` was checked without an account (parsed as Athena's dialect, columns and partitions compared with the events, its query run in DuckDB). The others are pointers to the vendors' own instructions.

```sql
-- duckdb.sql has these; here with a bucket
CREATE VIEW events AS SELECT * FROM read_json('s3://my-logs/yelloweye/dt=2026-12-24/hour=*/*.json.gz', format = 'newline_delimited', hive_partitioning = true, union_by_name = true);
SELECT DeviceName, ActionType, count(*) AS events FROM events GROUP BY ALL ORDER BY events DESC;
```

## What you can count on

- **Everything arrives, some of it twice.** The shipper goes on from the last place the destination confirmed. After an outage or a refusal it sends the last few hundred events again, and after a crash or a loss of power those of the last minutes: the place is written to the disk every one to ten minutes, because every write is an event that is shipped too. `DeviceName`, `SensorBootId` and `ReportId` together name an event; `duckdb.sql` shows how to keep one of each. OpenSearch replaces the first copy by itself, because the event has its own ID there.
- **An outage loses nothing** as long as the sensor keeps its files. The one-line installer sets `"keep-hours": 72`. A destination that is away longer than that loses the oldest hours, so set it to the longest outage you want to survive, and see to the disk.
- **Neither does a mistake.** Vector by itself drops what a destination refuses (a token that ran out, a bucket that is gone) and goes on behind it. [`run.sh`](run.sh) prevents that: on a refusal it stops Vector and starts it again at the last confirmed place, until the destination takes the events. Between the tries is a pause, which grows from ten seconds to five minutes. (Where events come in as syslog, nothing can be sent again: [One host that sends for others](#one-host-that-sends-for-others).)
- **An event the destination will never take does not stop the rest for ever.** When it objects to the *contents* of an event (a field of the wrong type, one that is too long), the events go out in small requests from then on, and that one is tried for an hour. Then it is passed over, and the journal says so and how many events were in those requests. Elasticsearch, OpenSearch and Loki keep the others of a request; most destinations drop the up to 19 others with it. When more than five requests in a row are refused (five more for every further hour), or nothing behind them is taken, that is not an event but a setting, and nothing is passed over. One gap is left: when a destination that refused everything like that takes events again in the very seconds of such a try, the few requests it refused just before are passed over with it.
- **A hole can be seen.** `ReportId` counts up by one per event and start of the sensor. In Sentinel that is [`reportid-gaps.kql`](../sentinel/queries/reportid-gaps.kql); `duckdb.sql` has the same as SQL.
- **It never comes before the host's work**: a low priority (`nice` 10), a fifth of the usual CPU share, 512 MB at most.
- **One destination does not have the secrets of another.** Each is a service of its own that cannot open the secrets of the others. They run under one account, though, so that is no wall against somebody who has taken one of them over.

**How much.** An event is about 820 bytes in the Defender format: the 4,844 events of one test recording are 4.0 MB, and 78 KB as one gzip file, the form in which they travel and lie in a bucket. (A test repeats itself more than a real host does, so expect less compression.) How many events a day a host makes depends on the profile and on what it does; measure one with `ls -l /var/log/yelloweye` before you buy a licence for a thousand.

## Running it

```bash
sudo ./setup.sh --status                    # what runs, how far it is, the last errors; exit code 3 when something is wrong
journalctl -u yelloweye-ship@s3 -f
sudo ./setup.sh s3 --name s3-archive ...    # a second one of the same kind
sudo ./setup.sh --update                    # Vector, run.sh and the unit of this kit; get.sh does it too
sudo ./setup.sh --remove s3                 # stop it, and delete its configuration, secrets and position
sudo ./setup.sh --uninstall                 # all of them, and Vector
```

```text
ship: http: active, 58 MiB of memory
ship: http: 259286 of 646198 bytes in the event files confirmed by the destination, the last of them at 11:05:12
```

To change a setting or a secret, run `setup.sh` again with all of them: it writes the configuration anew and goes on at the same place. For a new version of the kit that is not needed: the one-line installer, or `setup.sh --update`, puts the new programs in place, starts again what was running, and keeps every setting.

| Where | What |
|---|---|
| `/etc/yelloweye/ship/NAME.yaml` | The configuration. A new run of `setup.sh` replaces it |
| `/etc/yelloweye/ship/NAME.secrets/` | One file per secret, for root and the account (0640) |
| `/var/lib/yelloweye-ship/NAME/` | How far it is |
| `yelloweye-ship@NAME.service` | The service. For another limit of memory: `sudo systemctl edit yelloweye-ship@NAME` |

**Hosts without the internet.** Put `vector-0.60.0-x86_64-unknown-linux-musl.tar.gz` (or `-aarch64-`) from `https://packages.timber.io/vector/0.60.0/` next to `setup.sh`, say where it is with `--set VECTOR_URL=/root/vector-0.60.0-x86_64-unknown-linux-musl.tar.gz` (with `get.sh --ship` as well), or name a mirror of yours with `--set VECTOR_URL=https://mirror.example.com/...`. The checksum has to match in any case. An update that needs another version of Vector and cannot fetch it says so and goes on with the one that is there.

| What you see | What it is |
|---|---|
| `the destination has not confirmed anything yet`, with an error above it | The error is the destination's or the network's. The shipper keeps trying; put the setting right and run `setup.sh` again |
| Restarts in the journal, `the destination did not take some events` | It refuses them. The line before says why (401, 403: the secret or a right; 404: the name of the bucket, index or stream). Nothing is lost meanwhile. When you have put it right on the other side, the next try is at most five minutes away; `sudo systemctl restart yelloweye-ship@NAME` makes it now |
| `the destination objects to some events` | The same for what is in an event. The line before has the destination's reason, often a field whose type does not fit the mapping. Mend that within the hour, and nothing is passed over |
| `nothing is mounted at ...` | The directory of `file` is on a share that is not mounted. The shipper looks every ten seconds and goes on when it is |
| `they go out in smaller objects`, `back to objects of the usual size` | A lot of events is waiting for a bucket, and then no longer |
| `passed over N events` | The hour was over: that many events were in requests that were refused for their contents. They are still in the event files for as long as the sensor keeps them |
| `0 of N bytes confirmed` for five minutes with S3, Blob or Cloud Storage | Normal: an object is written when five minutes are full |
| Stopping a shipper with `--receive` takes half a minute | Vector waits that long for the sensors that are connected |
| `certificate verify failed` | A private authority: `TLS_CA_FILE` |
| Nothing for hours, and no error | Is the sensor writing? `sudo /usr/local/libexec/yelloweye/yelloweyed --doctor` |

## An agent you already have

Any agent that can follow a file with JSON lines will do. These configurations are complete, and what they have in common is the part that is easily got wrong: start at the beginning of a new file, remember the position on disk, know a file by its contents and not by its inode, take lines of up to 1 MB, and try again for ever.

One of them can lose events in a long outage. Fluent Bit reads on while the destination is away and keeps what it has read on the disk, and the configuration limits that to 2 GB (`storage.total_limit_size`). When it is full, the oldest go. It is there because a full disk is worse; raise it if you have the room and a busy host. The others stop reading and wait.

| File | For | Tested with |
|---|---|---|
| [`agents/fluent-bit.yaml`](agents/fluent-bit.yaml) | Fluent Bit 3.2 or newer | 4.2.0 |
| [`agents/filebeat.yml`](agents/filebeat.yml) | Filebeat 8.12 or newer, Elastic Agent | 9.2.3 |
| [`agents/otel-collector.yaml`](agents/otel-collector.yaml) | OpenTelemetry Collector (contrib) | 0.141.0 |
| [`agents/rsyslog.conf`](agents/rsyslog.conf) | rsyslog 8, to a syslog receiver with TLS | 8.2312 |
| [`agents/splunk/`](agents/splunk/) | Splunk Universal Forwarder | Not run: written from Splunk's documentation |

The account of the agent has to be in the group `yelloweye-logreaders`. Give nobody else that group: the files have command lines, account names and addresses in them.

## One host that sends for others

Sensors can send syslog to one host inside the network, and that one ships. On the relay (which may have a sensor or not):

```bash
sudo ./setup.sh s3 --set S3_BUCKET=my-logs --receive tcp:0.0.0.0:6514
```

On the others, in `/etc/yelloweye/yelloweyed.json`, and with the sandbox of the unit opened for that address:

```jsonc
"options": { "syslog": "tcp:192.0.2.10:6514", "syslog-format": "rfc5424", "syslog-max": 65000 }
```

```bash
sudo systemctl edit yelloweyed      # [Service]
                                    # IPAddressAllow=192.0.2.10
                                    # RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
sudo systemctl restart yelloweyed
```

This is plain text on the wire, and syslog has no answers. That makes a relay weaker than a shipper on every host:

- **What the relay cannot deliver it cannot read again.** When the destination is away, it holds a few requests and then reads no more, so the connections of the senders stand still. S3, Sentinel and any HTTP collector may also refuse for a while (a token that ran out) with the same effect. With the other destinations a request that is refused is lost. There the relay closes its port, so that the senders notice, and tries again after ten seconds, then twenty, up to five minutes; each try can cost another request. What is under way when a relay crashes is lost too.
- **What a sensor cannot send it does not keep for later.** It counts it, in every heartbeat, and its files have everything. Keep them for a few days. A sender such as rsyslog can have a queue of its own.
- **Use `tcp:`.** With `udp:` a sender does not notice that nobody listens.
- **A bucket takes memory for every sender.** Up to 500 events of each host wait in memory for their object, about 1.8 MB, and at the change of the hour twice that. For more than a hundred busy hosts, lower `S3_BATCH_SECONDS` or give the service more (`sudo systemctl edit yelloweye-ship@NAME`, `MemoryHigh=` and `MemoryMax=`).

Use it inside a network you trust. Where each host can reach the destination, let each host send.

## Without systemd, in a container, with your own Vector

`setup.sh --print` writes the finished configuration and changes nothing:

```bash
./setup.sh --print s3 --set S3_BUCKET=my-logs --set S3_REGION=eu-central-1 > yelloweye-s3.yaml
```

Vector 0.60 or newer runs it. Give it the event files, a directory for `data_dir`, and the secrets as files where the configuration says. Start it through [`run.sh`](run.sh) and not by itself: [without it](#what-you-can-count-on) a refused request is lost. For a bucket the configuration is a little different from the one `setup.sh` installs: an object ends at 500 events, so that a Vector without `run.sh` gets by with its memory too.

## What was tested, and against what

[`exec-corpus/shipping/lab.py`](../exec-corpus/shipping/lab.py) sends 2,500 recorded events of the sensor to each destination while files grow and a new one begins. On the way the receiver is taken away, the shipper is killed with SIGKILL, and the credentials are refused for a while. Then every event has to be there, unchanged. A second run with a wrong secret has to deliver nothing and say so. The same test with Vector alone, without `run.sh`, loses 500 of 2,500 events when Splunk, LogScale or Cloud Storage refuse the credentials for four seconds. `lab.py --poison` makes 12 of 3,000 events ones that the destination has to refuse, `lab.py --backlog 220` has three days of event files wait for a bucket and looks at the memory, and [`guard.py`](../exec-corpus/shipping/guard.py) tries `run.sh` with everything Vector can say. Results: [`exec-corpus/results/v11/shipping.md`](../exec-corpus/results/v11/shipping.md).

| Tested against | Destinations |
|---|---|
| The real server | Elasticsearch 9.2.3, OpenSearch, Apache Kafka, Loki |
| A server that speaks the protocol and checks signatures | S3 (the Versity gateway), Azure Blob (Azurite, Microsoft's emulator) |
| A stand-in written from the vendor's documentation | Splunk HEC, LogScale, Google Cloud Storage, Google SecOps, Datadog, the Logs Ingestion API, any HTTP collector, syslog over TLS |

**No test had an account at a cloud or a SIEM vendor.** The stand-ins check the address, the credentials, the headers and the form of every request. They cannot know what a vendor has changed since, so try a destination of the third row with one host before you roll it out.
