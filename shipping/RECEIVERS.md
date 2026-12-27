# Receiving the events

[`README.md`](README.md) is about the host: what sends the events, and how. This is about the other end: what to set up in the SIEM or on the log server before the first host sends to it.

- [The order of things](#the-order-of-things)
- [Certificates and who may send](#certificates-and-who-may-send)
- [A central syslog server](#a-central-syslog-server): rsyslog or syslog-ng
- [Splunk](#splunk) · [CrowdStrike LogScale](#crowdstrike-logscale) · [Google SecOps](#google-secops) · [IBM QRadar](#ibm-qradar) · [ArcSight](#arcsight) · [Graylog](#graylog) · [OpenSearch](#opensearch)
- [Logstash](#logstash) · [Cribl Stream](#cribl-stream) · [Panther](#panther) · [Sumo Logic](#sumo-logic)
- [Is everything arriving](#is-everything-arriving)
- [What was tested, and what was not](#what-was-tested-and-what-was-not)

Microsoft Sentinel has a runbook of its own, [`DEPLOY-AND-TEST.md`](../DEPLOY-AND-TEST.md). What Elasticsearch needs is in [`README.md`](README.md#elastic).

Below, `D` stands for `sudo /opt/yelloweye/shipping/setup.sh` on a host with the sensor.

## The order of things

1. Set up the receiver.
2. Let one host send, and look at what `setup.sh` says. `delivered: the destination has confirmed ...` is the answer of the receiver.
3. Look at some events of each kind in the SIEM: is the time the time of the event, is the host the host, are the fields fields?
4. Measure what a day of that host is (`ls -l /var/log/yelloweye`), and only then let the others send.

**Which format.** An event is one JSON object in a line. In the Defender format, which is the default, it is flat: `ActionType`, `DeviceName`, `ProcessCommandLine`, 50 names in all ([the table](../sentinel/table.json)). The one exception is `AdditionalFields`, which is a text with JSON in it. The files in [`receivers/`](receivers/) are for this format; the two syslog servers and Logstash take both. With `"output": {"files": {"format": "ecs"}}` the events are in the Elastic Common Schema, nested, and `yelloweye.AdditionalFields` is an object.

**Two fields to build on.** `ActionType` says what happened and is what a SIEM should file an event by. `DeviceName`, `SensorBootId` and `ReportId` together name one event, and [show what is missing](#is-everything-arriving).

## Certificates and who may send

A receiver with TLS needs a certificate with the name in it that the hosts use for it, as a subject alternative name. The shipper checks both, the authority and the name. When the certificate is from an authority of your own, give the hosts that authority: `--set TLS_CA_FILE=/root/siem-ca.pem`.

Over HTTP a token or a password shows who sends. **Syslog has nothing like that**: the shipper has no client certificate, so whoever reaches the port can write events in the name of any host. Let the firewall admit your hosts only.

## A central syslog server

For a network with a log server already, or for a SIEM that collects files. The server writes the events back into files of JSON lines, one per host and hour, the same lines the sensor wrote. The agent of your SIEM then reads them there. The configurations in [`agents/`](agents/) do that with another directory in them.

| File | For | Put it at |
|---|---|---|
| [`receivers/rsyslog.conf`](receivers/rsyslog.conf) | rsyslog 8.2108 or newer (`rsyslogd -v`) with `rsyslog-gnutls` | `/etc/rsyslog.d/40-yelloweye-central.conf` |
| [`receivers/syslog-ng.conf`](receivers/syslog-ng.conf) | syslog-ng 4 | `/etc/syslog-ng/conf.d/yelloweye-central.conf` |

On the server, for rsyslog on Debian or Ubuntu, where it runs as `syslog` (on RHEL it runs as root, so leave out the two mentions of `syslog`):

```bash
sudo apt-get install rsyslog-gnutls
sudo install -d -o root -g syslog -m 0750 /etc/rsyslog.d/tls
sudo install -o root -g syslog -m 0640 ca.crt server.crt server.key /etc/rsyslog.d/tls/
sudo install -d -o syslog -g adm -m 0750 /var/log/yelloweye-central
sudo install -m 0644 rsyslog.conf /etc/rsyslog.d/40-yelloweye-central.conf
sudo rsyslogd -N1 && sudo systemctl restart rsyslog
```

On the hosts:

```bash
D syslog --set SYSLOG_ADDRESS=logs.example.com:6514 --set TLS_CA_FILE=/root/siem-ca.pem
```

If the server takes syslog over TCP already, `rsyslogd -N1` says `module 'imtcp' already in this config`. Then take the line `module(load="imtcp")` out of our file; the rest stays, and the other port is not touched.

What is easily got wrong, and is right in these files:

- **The length of a message.** rsyslog cuts at 8 KB as it comes, and half an event is no JSON any more.
- **How many hosts.** syslog-ng takes [10 connections](https://syslog-ng.github.io/admin-guide/060_Sources/170_Syslog/000_syslog_source_options.html) as it comes, and every host keeps one open. The eleventh host is refused.
- **The name of the host.** syslog-ng puts the address of the sender in its place unless told to keep it. And it is text from the network that becomes the name of a file, so both files take the slashes out.

Nothing deletes the files. systemd can, here after seven days:

```bash
echo 'e /var/log/yelloweye-central - - - 7d' | sudo tee /etc/tmpfiles.d/yelloweye-central.conf
```

For a relay that ships on by itself, without files in between, there is the shipper with [`--receive`](README.md#one-host-that-sends-for-others).

## Splunk

1. **An index.** *Settings, Indexes, New Index*, for example `linux`.
2. **The source type.** Put [`agents/splunk/props.conf`](agents/splunk/props.conf) into an app on the indexers and search heads (Splunk Cloud: a private app). It defines `yelloweye:json`.
3. **A token.** *Settings, Data inputs, HTTP Event Collector*. Under *Global Settings*, *All Tokens* has to be *Enabled*. Then *New Token*, with the index of step 1 among its allowed indexes and as its default, and without indexer acknowledgment, which the shipper does not use. The same as a file, in an app on the instance that receives:

```ini
# inputs.conf
[http]
disabled = 0

[http://yelloweye]
token = 00000000-0000-0000-0000-000000000000
index = linux
indexes = linux
```

An index the token does not allow is refused, and the shipper says so and keeps trying. The port is 8088 unless changed. Splunk: [HTTP Event Collector with configuration files](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/9.3/get-data-with-http-event-collector/set-up-and-use-http-event-collector-with-configuration-files).

```bash
D splunk --set SPLUNK_HEC_URL=https://splunk.example.com:8088 --set SPLUNK_INDEX=linux --env-file /root/splunk.env      # SPLUNK_HEC_TOKEN
```

Look: `index=linux sourcetype="yelloweye:json" | stats count latest(_time) by DeviceName`. Fields inside `AdditionalFields` need `| spath input=AdditionalFields`.

## CrowdStrike LogScale

In the repository: *Settings, Ingest tokens, Add token*. Assign the parser `json`, or none: the shipper sends `json` as the source type, which is what LogScale chooses the parser by. CrowdStrike: [ingest tokens](https://library.humio.com/falcon-logscale-cloud/ingesting-data-tokens.html). For Falcon Next-Gen SIEM it is an *HEC / HTTP Event Connector* and its API key.

```bash
D logscale --set LOGSCALE_URL=https://cloud.community.humio.com --env-file /root/logscale.env      # LOGSCALE_TOKEN
```

## Google SecOps

1. **A log type.** *Settings, Data Management, Available Log Types, Create Custom Log Type* (on a platform with the SIEM only: *Settings, Available Log Types*). Vendor/Product `Yelloweye`, Log Type `YELLOWEYE`. Google adds `_CUSTOM` to it. It can be used about ten minutes later ([Google](https://docs.cloud.google.com/chronicle/docs/event-processing/request-log-type)).
2. **A host that sends**, so that there are events to try the parser on:

```bash
D secops --set SECOPS_CUSTOMER_ID=01234567-89ab-cdef-0123-456789abcdef --set SECOPS_LOG_TYPE=YELLOWEYE_CUSTOM --set GCP_CREDENTIALS_FILE=/root/ingestion.json
```

3. **The parser.** In the parser settings of the console, create a custom parser for `YELLOWEYE_CUSTOM` with the contents of [`receivers/secops-parser.conf`](receivers/secops-parser.conf). Let it validate, look at some of the UDM events it shows, and submit. It takes 15 to 30 minutes to be used everywhere.

| `ActionType` | UDM event |
|---|---|
| `ProcessCreated`, `ProcessExited` | `PROCESS_LAUNCH`, `PROCESS_TERMINATION`, with the parent in `principal.process` |
| `FileCreated`, `FileDeleted`, `FileRenamed` | `FILE_CREATION`, `FILE_DELETION`, `FILE_MOVE` |
| `FileModified` and the changes of mode, owner, capabilities, attributes and times | `FILE_MODIFICATION` |
| `SensitiveFileRead`, `FileRead` | `FILE_READ` |
| `ConnectionSuccess`, `ConnectionFailed`, `InboundConnectionAccepted` | `NETWORK_CONNECTION`. The principal is the end that began it, so for an accepted connection that is the other machine |
| `DnsQuery` | `NETWORK_DNS` |
| `LogonSuccess`, `LogonFailed` | `USER_LOGIN`, a failure with `AUTH_VIOLATION` and `BLOCK` |
| Everything else | `GENERIC_EVENT`, with `ActionType` in `metadata.product_event_type` |

`AdditionalFields` stays in the raw log. **This parser has not run in Google's service**, see [below](#what-was-tested-and-what-was-not).

## IBM QRadar

There is no DSM for Yelloweye, so make a log source type of your own in the DSM Editor. The events come as JSON behind an RFC 5424 header.

1. **The log source type.** *Admin, DSM Editor, Create New*, for example `Yelloweye`.
2. **Its properties.** Tick *Override system behaviour* on each of these and give it an expression of the type JSON. A path begins with a slash, and the names are in quotation marks ([IBM, QRadar Administration Guide](https://www.ibm.com/docs/en/SS42VS_7.6.0/pdf/b_qradar_admin_guide.pdf), "JSON keypath expressions"). Event ID has to be among them, or QRadar parses none of the others:

| Property | Expression |
|---|---|
| Event ID | `/"ActionType"` |
| Username | `/"AccountName"`, and as the second `/"InitiatingProcessAccountName"` |
| Source IP, Source Port | `/"LocalIP"`, `/"LocalPort"` |
| Destination IP, Destination Port | `/"RemoteIP"`, `/"RemotePort"` |

   For `InboundConnectionAccepted` and the logons it is the other way round: there `RemoteIP` is where it came from. A rule that looks at Source IP has to know that, or use custom properties `RemoteIP` and `LocalIP` in the place of these four.

3. **The rest of the fields.** On the *Configuration* tab, *Enable Property Autodetection*, format JSON, makes a custom property of every name it sees. Its threshold ends the search after a number of events without a new one; `0` lets it go on. For a few fields only, make them by hand: `/"ProcessCommandLine"`, `/"FolderPath"`, `/"InitiatingProcessFileName"`. What is in `AdditionalFields` is a text to QRadar. For a field from there use a regular expression, or [the ECS format](#the-order-of-things), in which the path is `/"yelloweye"/"AdditionalFields"/"Reason"`, and all the others are different ones as well.
4. **Event mappings.** On that tab, one for each `ActionType` you want to see under a name, with a QID of yours. The category is the one the events have there; leave it at `unknown` and it has to be `unknown` in every mapping. [The list of the types](../README.md#event-types).
5. **The log source.** Protocol *TLS Syslog*, port 6514 (one log source has the port), certificate as PKCS12 or PEM with a key in PKCS8/DER. Raise *Max Payload Length* to 64000 or the most your version takes: a cut event is no JSON. For many hosts on this one port, *Use As A Gateway Log Source* with this *Log Source Identifier Pattern*, which takes the name out of the header ([IBM](https://www.ibm.com/docs/en/dsm?topic=options-tls-syslog-protocol-configuration)):

```text
$1=^<134>1 \S+ (\S+) yelloweye
```

6. *Deploy Changes*, and on the hosts:

```bash
D syslog --set SYSLOG_ADDRESS=qradar.example.com:6514 --set TLS_CA_FILE=/root/siem-ca.pem
```

QRadar can also use a certificate it has made itself (`/opt/qradar/conf/trusted_certificates/syslog-tls.cert` on the Event Collector). Whether the name in it is the one your hosts use, look before you rely on it.

## ArcSight

**There is no parser for ArcSight here**, because there was no ArcSight to write one on. This is the way we would go, from the [FlexConnector Developer's Guide](https://www.microfocus.com/documentation/arcsight/arcsight-smartconnectors-8.4/pdfdoc/flexconn_devguide/flexconn_devguide.pdf). Its *JSON Multiple Folder Follower* reads JSON files, so the events need no syslog:

1. Let the hosts write to a share the connector can read, `D file --set FILE_DIR=/srv/staging`, or put [a central syslog server](#a-central-syslog-server) on the machine of the connector.
2. Install the SmartConnector as *ArcSight FlexConnector JSON Multiple Folder Follower*, with that directory, the wildcard `*.json` and the configuration file name `yelloweye`.
3. Write `ARCSIGHT_HOME/user/agent/flexagent/yelloweye.jsonparser.properties`: a `token[x].name`, `.type` and `.location` for each field, and the mappings:

| Field of the ArcSight event | From |
|---|---|
| `deviceVendor`, `deviceProduct`, `deviceVersion` | `Truvis`, `Yelloweye` as constants, `SensorVersion` |
| `deviceEventClassId`, `name` | `ActionType` |
| `deviceReceiptTime`, `deviceHostName`, `externalId` | `TimeGenerated`, `DeviceName`, `ReportId` |
| `sourceAddress`, `sourcePort`, `destinationAddress`, `destinationPort` | `LocalIP`, `LocalPort`, `RemoteIP`, `RemotePort`; the other way round for `InboundConnectionAccepted` and logons |
| `sourceUserName`, `destinationUserName` | `InitiatingProcessAccountName`, `AccountName` |
| `sourceProcessName`, `destinationProcessName` | `InitiatingProcessFolderPath`; `FolderPath` of `ProcessCreated` |
| `filePath`, `oldFilePath`, `fileHash` | `FolderPath`, `PreviousFolderPath`, `SHA256` |
| `deviceCustomString1`, `deviceCustomString2` | `ProcessCommandLine`, `InitiatingProcessCommandLine` |

Two things to try first with a file of a few events. The guide's example has its events in an array under a name (`trigger.node.location=/entries`), and ours are one object per line, without a name above them. And most text fields end at 1,023 characters, so long command lines are cut.

## Graylog

1. **The input.** *System, Inputs, Syslog TCP*: port 6514, *TLS cert file* and *TLS private key file* as paths on the Graylog server, *Enable TLS*. Leave *Null frame delimiter* off. The longest message is 2 MB as it comes, which is enough.
2. **The rule.** *System, Pipelines, Manage rules, Create Rule, Use Source Code Editor*, with the contents of [`receivers/graylog-rule.txt`](receivers/graylog-rule.txt). It makes a field of every member of the event.
3. **The pipeline.** A new one with the rule in stage 0, and under *Pipeline connections, Edit connections* the stream the events are in (*Default Stream*, if there is no other). Graylog: [pipeline usage](https://go2docs.graylog.org/current/making_sense_of_your_log_data/pipeline_usage.html).

```bash
D syslog --set SYSLOG_ADDRESS=graylog.example.com:6514 --set TLS_CA_FILE=/root/siem-ca.pem
```

Look: `application_name:yelloweye AND ActionType:LogonFailed`. `source` is the host, and `timestamp` the time of the event.

## OpenSearch

The index template first, or numbers and times become text:

```bash
curl -u admin -H 'Content-Type: application/json' -X PUT https://opensearch.example.com:9200/_index_template/yelloweye \
  --data-binary @/opt/yelloweye/shipping/consumers/opensearch-index-template.json
```

Then an account that may write to `yelloweye-*` and create these indexes, and on the hosts [`setup.sh opensearch`](README.md#opensearch).

## Logstash

[`receivers/logstash.conf`](receivers/logstash.conf) is the whole pipeline: an HTTP input with TLS and a password, the event as fields with its own time, and Elasticsearch as the output, which you replace with yours. Its head says where to put it and how the two passwords go into Logstash's keystore. On a host, the password as Logstash wants it, in a file only root can read:

```bash
sudo install -m 0600 /dev/null /root/http.env
read -rsp 'Password: ' P; printf 'HTTP_AUTH_VALUE=Basic %s\n' "$(printf 'yelloweye:%s' "$P" | base64 -w0)" | sudo tee /root/http.env >/dev/null; unset P
```

```bash
D http --set HTTP_URL=https://logstash.example.com:8443 --set TLS_CA_FILE=/root/siem-ca.pem --env-file /root/http.env
```

Logstash answers 200 when the events are in its queue, not when Elasticsearch has them. The queue is in memory unless [`queue.type: persisted`](https://www.elastic.co/docs/reference/logstash/persistent-queues) is in `logstash.yml`, and what is in memory is gone after a crash.

## Cribl Stream

A *Raw HTTP/S* source ([Cribl](https://docs.cribl.io/stream/sources-raw-http/)):

- **Port** and a **certificate** (*TLS Settings*). In Cribl.Cloud the port is one of 20000 to 20010.
- **An auth token.** Cribl compares the whole header with it, so the word `Bearer` is not in it: `HTTP_AUTH_VALUE=1234`.
- **Event Breakers:** a ruleset of the type [*JSON Newline Delimited*](https://docs.cribl.io/stream/event-breaker-types/), with the time taken from `TimeGenerated` (in the ECS format `@timestamp`).

```bash
D http --set HTTP_URL=https://cribl.example.com:20000/yelloweye --env-file /root/http.env      # HTTP_AUTH_VALUE=1234
```

The event is in `_raw`. A Parser function of the type JSON in the pipeline makes fields of it, if a destination wants those.

## Panther

1. **The schema.** [`receivers/panther-schema.yml`](receivers/panther-schema.yml) has every field with its type, the time of the event, and the indicators (addresses, names, hashes). In the console *Schemas, Create New*, with the ID `Custom.Yelloweye`, or with the Panther Analysis Tool (`update-custom-schemas`).
2. **The source.** *Log Sources, Create New, HTTP*, with this schema, authentication *Bearer*, and the token without the word `Bearer` ([Panther](https://docs.panther.com/data-onboarding/data-transports/http)). It takes some minutes until the address answers.

```bash
D http --set HTTP_URL=https://logs.example.runpanther.net/http/0123 --set HTTP_BATCH_BYTES=1000000 --env-file /root/http.env      # HTTP_AUTH_VALUE=Bearer 1234
```

Panther takes 1 MB per request at most, which is what `HTTP_BATCH_BYTES` is for ([more](#requests-of-1-mb)).

## Sumo Logic

On a hosted collector, *Add Source, HTTP Logs & Metrics* ([Sumo Logic](https://help.sumologic.com/docs/send-data/hosted-collectors/http-source/logs-metrics/)). Leave *Timestamp Parsing* on, and switch *Multiline Processing* off, because every line is an event; *One Message Per Request* stays off too. At the end choose *Auth Header* and not *Presigned URL*: then the secret is not in the address.

```bash
D http --set HTTP_URL=https://collectors.example.sumologic.com/receiver/v1/http --set HTTP_AUTH_HEADER=x-sumo-token --set HTTP_BATCH_BYTES=1000000 --env-file /root/http.env      # HTTP_AUTH_VALUE=the token
```

Look: `_sourceCategory=yelloweye | json "ActionType", "DeviceName" | count by ActionType, DeviceName`, with the category you have given the source.

### Requests of 1 MB

Panther and Sumo Logic want no more than 1 MB in a request, Sumo Logic counted before compression. `HTTP_BATCH_BYTES=1000000`, as in the commands above, keeps every request below that, before compression. Take it for any other collector that has a limit, too.

Without it the shipper usually sends once a second and stays far below 1 MB as well. But after an outage, or on the first day, it sends what is waiting in requests of up to 5 MB. A receiver that answers 413 loses nothing by that: the shipper then goes on in small requests. We do not know that every receiver does answer so.

A shipper that is there already gets the setting by running `setup.sh http` again with all of its settings. It goes on at the same place.

## Is everything arriving

`ReportId` goes up by one with each event of a start of the sensor, so a missing number is a missing event. For Splunk:

```text
index=linux sourcetype="yelloweye:json"
| stats dc(ReportId) as have min(ReportId) as first max(ReportId) as last by DeviceName, SensorBootId
| eval missing = last - first + 1 - have
| where missing > 0
```

The same as [KQL](../sentinel/queries/reportid-gaps.kql) and [SQL](consumers/duckdb.sql). Some events can come twice, which is why this counts different numbers and not events. Events of the last seconds may still be on their way.

A host that has gone quiet shows as well: `SensorHeartbeat` comes every minute, whatever else happens. Make a rule of it, for hosts that have sent one in the last day and none in the last ten minutes.

## What was tested, and what was not

[`exec-corpus/shipping/receivers.py`](../exec-corpus/shipping/receivers.py) starts the receiver with the file of the kit, lets the shipper send recorded events of the sensor to it, and compares every member of every event with what was sent. Results: [`exec-corpus/results/v12/siem-receivers.md`](../exec-corpus/results/v12/siem-receivers.md).

| | |
|---|---|
| Run by the program it is for | rsyslog, syslog-ng, Logstash (into a real Elasticsearch), Graylog Open; Panther's schema by Panther's own `pantherlog` |
| Run by a reading of the documentation, not by the product | The parser for Google SecOps. Its fields and values were looked up in Google's list |
| Written from the vendor's documentation, not run | Splunk, LogScale, QRadar, Cribl Stream, Sumo Logic, and Panther's HTTP source |
| Only a way to go, nothing finished | ArcSight |

Names of menus change with the version of a product. If one here is not where it says, look at the page of the vendor next to it, and tell us.
