# Reading what the shipper wrote, kit v12 (2026-12-25)

Made with `exec-corpus/shipping/consumers.py`: the shipper writes recorded events as it would into a bucket, and the kit's SQL reads them.

```text
ok   written by the shipper: 2756 events, 1 objects
ok   duckdb.sql: every event is counted: 2756 of 2756; 40 rows
ok   duckdb.sql: no number is missing: [('vm', '587ff8ef-tqlac6', 0)]
ok   duckdb.sql: refused logons: 0 rows
ok   duckdb.sql: the view 'once' has each event once
ok   athena.sql: the columns are those of the kit's table: 48; differ: none
ok   athena.sql: every column of the events is there: 43; not: none
ok   athena.sql: and of that type
ok   athena.sql: the partitions are the directories: ['yelloweye/dt=2026-12-25/hour=07']
ok   athena.sql: the query runs (in DuckDB, translated): 0 rows
ok   s3-writer-policy.json: may write below the prefix, and neither read nor delete
0 wrong
```
