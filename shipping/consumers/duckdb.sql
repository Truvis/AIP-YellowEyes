-- duckdb.sql: read the objects of the destinations "s3", "azure-blob", "gcs" and "file" on a laptop, without a
-- server: duckdb -c ".read duckdb.sql", with the place of yours in the first statement. For S3:
--   INSTALL httpfs; LOAD httpfs; CREATE SECRET (TYPE s3, PROVIDER credential_chain);
--   and 's3://my-logs/yelloweye/dt=*/hour=*/*.json.gz' as the place.
CREATE VIEW events AS
SELECT * FROM read_json('yelloweye/dt=*/hour=*/*', format = 'newline_delimited', hive_partitioning = true,
                        union_by_name = true, sample_size = -1, maximum_object_size = 1048576);

-- What there is, by host and type.
SELECT DeviceName, ActionType, count(*) AS events FROM events GROUP BY ALL ORDER BY events DESC;

-- Each event once, although a delivery can be repeated: SensorBootId and ReportId number them.
CREATE VIEW once AS
SELECT * FROM events QUALIFY row_number() OVER (PARTITION BY DeviceName, SensorBootId, ReportId ORDER BY TimeGenerated) = 1;

-- Is anything missing? The numbers of one start of the sensor have no holes, unless a filter of a later
-- output or of the shipper made them.
SELECT DeviceName, SensorBootId, max(ReportId) - min(ReportId) + 1 - count(*) AS missing FROM once GROUP BY ALL;

-- Who was refused, and from where.
SELECT RemoteIP, AccountName, count(*) AS refused FROM once WHERE ActionType = 'LogonFailed' GROUP BY ALL ORDER BY refused DESC;
