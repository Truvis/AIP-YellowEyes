# The one-line installer and the shipper under a real systemd

Host: 6.18.44-fc-v5705, systemd 255 (255.4-1ubuntu8.19). Sensor: yelloweyed ref-0.8.0 abi 4.

| Check | Result | Detail |
|---|---|---|
| get.sh: 25 wrong uses each say what is wrong, exit 1, and leave nothing behind | PASS | all of them |
| a download that breaks off runs nothing | PASS | exit 2 |
| nor does one that breaks off in the last line, wherever | PASS | 69 places, silent in all of them |
| curl: an https:// address that leads to an http:// one is not followed | PASS | exit 1, and 0 without the detour; yelloweye: cannot fetch https://127.0.0.1:8902/astray/kit.tar.gz. Behind a proxy: sudo htt |
| wget: an https:// address that leads to an http:// one is not followed | PASS | exit 1, and 0 without the detour; yelloweye: cannot fetch https://127.0.0.1:8902/astray/kit.tar.gz. Behind a proxy: sudo htt |
| not as root | PASS | exit 1: yelloweye: run this as root: curl ... / sudo bash |
| --check looks at the whole host and changes nothing | PASS | exit 0; result: can run, with the warnings above (0 failed, 2 warnings); yelloweye: nothing was changed. |
| curl ... | bash installs, enables and starts the sensor | PASS | exit 0; yelloweye: done. Look at the events:   sudo sh -c 'tail -f /var/log/yelloweye/events-*.json' |
| with what was asked for: profile minimal, 100 hours | PASS | {"profile": "minimal", "events": {}, "syscalls": ["default"], "filters": [], "profile_filters": true, "repeats": {}, "watch": {"read": ["default"], "write": ["default"], "sockets": ["default"]}, "outp |
| the kit belongs to root and nobody else can write to it | PASS | root:root 755 |
| nothing of the installation is left lying about | PASS |  |
| a run that ends while it changes the kit: the old one is there again | PASS | exit 1; /opt/yelloweye  |
| the installer says that the destination has confirmed events | PASS | ship: delivered: the destination has confirmed the first 309165 bytes of events |
| every event of the files is at the destination | PASS | missing, there, twice: 0 310 0 |
| the shipper has an account of its own and no capability | PASS | yelloweye-ship CapInh: 0000000000000000 CapPrm: 0000000000000000 CapEff: 0000000000000000 CapBnd: 0000000000000000 CapAmb: 0000000000000000  |
| the secret is in one file, for root and that account, and nowhere else | PASS | /etc/yelloweye/ship/http.secrets/HTTP_AUTH_VALUE root:yelloweye-ship 640  |
| the account can read the events and not write them, and not read the configuration of the sensor's neighbours | PASS |  |
| no core dump of it, which would have the secret in it, and no processes of others to be seen | PASS | Max core file size 0 0 bytes  |
| --status says that it runs and how far it is | PASS | exit 0; ship: http: active, 63 MiB of memory ship: http: 309165 of 1220742 bytes in the event files confirmed by the destination, the last of them at 12:58:35  |
| a second run updates and restarts, and leaves the configuration alone | PASS | exit 0 |
| the shipper goes on across it | PASS | missing, there, twice: 0 2185 0 |
| it brings run.sh and the unit of the shipper up to date as well, starts it again, and leaves its settings alone | PASS | ship: the shipper is updated, and what was running has been started again |
/opt/yelloweye/shipping/vector-0.60.0-x86_64-unknown-linux-musl.tar.gz
| an archive of Vector that lay in the old kit is in the new one | PASS |  |
| setup.sh --update with nothing new starts nothing again | PASS | exit 0; ship: the shipper is up to date |
| and with a Vector that cannot be fetched it says so, keeps the old one, and updates the rest | PASS | exit 0; ship: the Vector that is there stays, and goes on working |
| a password in the address of the kit is not written down | PASS | Made by get.sh from http://127.0.0.1:8900/kit.tar.gz. It is replaced as a whole by the next run. |
| install.sh --as-root: the event files go to the account of the service, which goes on writing them | PASS | exit 0; root:yelloweye-logreaders  |
| install.sh without --as-root: the event files go to the account of the service, which goes on writing them | PASS | exit 0; yelloweye:yelloweye-logreaders  |
| --replace-config --config: the new one is used and the old one is kept beside it | PASS | exit 0; ship yelloweyed.json yelloweyed.json.bak-20261225T125904Z  |
| a kit that somebody put there by hand is kept under another name | PASS | /opt/yelloweye.before-20261225T125902Z |
| VECTOR_URL can be a file | PASS | ship: vector: from /run/yelab/www/vector.tgz |
| set up a second time: it waits for a confirmation of its own | PASS | exit 0; ship: delivered: the destination goes on confirming events, 3849131 bytes by now |
| settings that Vector does not take leave the shipper that works alone | PASS | exit 1; ship: Vector does not take the configuration (above). The one that was there stays as it is |
| get.sh: the sensor is installed and the shipper is not: exit 4, and what is missing | PASS | exit 4; yelloweye: the sensor is installed and runs, but the shipper is not set up (above). When that is put right: sudo bash /opt/yelloweye/shipping/setup.sh file ... |
| the account cannot put anything where root works | PASS | /var/lib/yelloweye-ship root:root 755 /etc/yelloweye/ship root:yelloweye-ship 750  |
| a destination that answers 403: --status says so | PASS | exit 3; reason=Custom retry strategy: Forbidden |
| and once it takes events again, every one is there | PASS | missing, there, twice: 0 5654 0 |
| the shipper killed with SIGKILL: systemd starts it again, every event is there | PASS | missing, there, twice: 0 5654 0 |
| a second destination beside it: a directory | PASS | exit 0; missing, there, twice: 0 6011 0; dt=2026-12-25/hour=12/vm.json |
| a directory the account cannot write to is refused, with what to do | PASS | ship: the account yelloweye-ship cannot write to /srv/roots. For example: chgrp yelloweye-ship /srv/roots && chmod 2770 /srv/roots |
| nor one the service does not see: below /root, /home, /run/user, /tmp, /var/tmp | PASS | all refused |
# file.yaml: Vector configuration, made by shipping/setup.sh (file) of Yelloweye. A new run of it replaces
# this file; to keep changes of your own, give the copy another name and a service of its own.
data_dir: /var/lib/yelloweye-ship/file
# Where the events come from: the files the sensor writes on this host.
sources:
  yelloweye:
    type: file
    include: ["/var/log/yelloweye/events-*.json"]
    # A file is known by its first line, which no other file has (it holds a time to the
    # millisecond, the start of the sensor and a number). The inode would not do: the file system
    # gives it to a new file once the sensor has deleted an old one.
    fingerprint: {strategy: checksum, lines: 1, ignored_header_bytes: 0}
    read_from: beginning
    oldest_first: true
    # How often Vector looks for a new file, of which there is one an hour, and how often it writes down
    # how far it is. The second makes two events for the sensor each time, which are then shipped as well.
    glob_minimum_cooldown_ms: 15000
    max_line_bytes: 1048576

transforms:
  # One log per event: .message is the line as the sensor wrote it. The rest is what a destination
  # files it by, taken from either form of an event ("defender" or "ecs").
  lines:
    type: remap
    inputs: [yelloweye]
    source: |
      line = string!(.message)
      event = object(parse_json(line) ?? {}) ?? {}
      time = parse_timestamp(event.TimeGenerated, "%+") ?? parse_timestamp(event."@timestamp", "%+") ?? now()
      host = string(event.DeviceName) ?? string(event.host.name) ?? get_hostname() ?? "unknown"
      action = string(event.ActionType) ?? string(event.event.action) ?? "unknown"
      # The host goes into paths and keys, so it keeps only what a host name has.
      host = replace(host, r'[^A-Za-z0-9._-]', "_")
      # The same for every delivery of one event: the start of the sensor and the number in it.
      start = string(event.SensorBootId) ?? string(event.yelloweye.SensorBootId) ?? null
      number = event.ReportId || event.event.sequence
      . = {"message": line, "timestamp": time, "host": host, "action": action}
      if start != null && number != null { .id = sha1(host + "/" + string!(start) + "/" + to_string!(number)) }
sinks:
  file:
    type: file
    inputs: [lines]
    path: "/home/jane/x/dt=%Y-%m-%d/hour=%H/{{ host }}.json"
    encoding: {codec: text}
    framing: {method: newline_delimited}
    # A file is closed when it has been quiet for ten minutes.
    idle_timeout_secs: 600
    acknowledgements: {enabled: true}
| a Vector of one's own may have it | PASS |  |
| a share that is not mounted: nothing goes into the directory below it, and --status says why | PASS | exit 0, --status 3; ship:   yelloweye-ship@share.service: Failed with result 'exit-code'. |
| and when it is, everything goes there | PASS | missing, there, twice: 0 6406 0 |
| a bucket that cannot be reached: exit 3, and what Vector says | PASS | exit 3; ship:   2026-12-25T13:00:38.291897Z ERROR vector::topology::builder: msg="Healthcheck timed out." component_kind="sink" component_type="azure_blob" component_id |
| run.sh looks after the size of its objects, so the configuration has the usual one | PASS |     batch: {timeout_secs: 300, max_bytes: 10000000} |
| it can read its own secret and not those of the others | PASS | exit 0 and 1 |
| --status waits for no pipe and follows no link that the account has put there | PASS | exit 3; 0 of 6823110 bytes 0 of 6873794 bytes  |
| what is typed at the terminal is what is used: a % in an address, quotation marks around a token | PASS |  uri: "https://x.example/a{{ percent }}20b"; 'in quotes' |
| what setup.sh starts as the account does not have root's terminal | PASS | closed |
| --receive: a sensor sends syslog to a shipper, which sends it on | PASS | exit 0; 211 of 211 events, as the sensor wrote them |
| and nothing in them has changed | PASS | 0 differ |
| --remove: that one is gone, the others run | PASS | exit 0; active active inactive  |
| --receive and a destination that refuses: the port is closed until it takes events again | PASS | before: yes; then closed; then 98 events |
| --uninstall that does not work says so, ends with 1 and leaves the kit for the next try | PASS | exit 1; yelloweye: the shipper could not be removed (above). /opt/yelloweye stays for the next try |
| a configuration that is not from setup.sh does not keep the rest from being removed, and stays | PASS | ship: left /etc/yelloweye/ship/http.custom.yaml, which is not from this script |
| --uninstall takes programs, units, kit, shippers and their secrets away | PASS | exit 0; left: /etc/yelloweye /opt/yelloweye.before-20261225T125902Z uid=996(yelloweye) gid=995(yelloweye) groups=995(yelloweye) |
| and leaves the configuration and the events | PASS |  |
| the host itself has nothing of it | PASS |  |

Failures: 0. Skipped: 0.
