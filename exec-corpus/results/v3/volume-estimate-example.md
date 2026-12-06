Sample: 1020 records from synthetic (gen_events.py). Billable bytes = string length of each written value.

| ActionType | Events/host/day | Avg billable bytes | GB/day per host | GB/day for fleet | Share |
|---|---|---|---|---|---|
| FileCreated | 120,000 | 356 | 0.0427 | 17.09 | 53% |
| ProcessCreated | 40,000 | 519 | 0.0207 | 8.30 | 26% |
| ProcessExited | 40,000 | 269 | 0.0108 | 4.30 | 13% |
| ConnectionRequest | 15,000 | 372 | 0.0056 | 2.23 | 7% |
| FileModeChanged | 2,000 | 343 | 0.0007 | 0.27 | 1% |
| SensorHeartbeat | 1,440 | 226 | 0.0003 | 0.13 | 0% |
| ListeningConnectionCreated | 200 | 345 | 0.0001 | 0.03 | 0% |
| MemfdCreated | 50 | 342 | 0.0000 | 0.01 | 0% |
| **Total** (400 hosts) | | | 0.0809 | **32.36** | |

Columns by share of billable bytes in the sample:
  FilePath                           9.9%
  SensorBootId                       8.9%
  DeviceId                           7.9%
  Computer                           7.9%
  SHA256                             6.5%
  TimeGenerated                      5.9%
  InitiatingProcessUniqueId          5.3%
  AdditionalFields                   5.1%
  InitiatingProcessCreationTime      4.9%
  InitiatingProcessCommandLine       3.6%

Dropping AMA's FilePath column in the DCR transform (| project-away FilePath) saves about 9.9%.
