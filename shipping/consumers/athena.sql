-- athena.sql: a table for Amazon Athena over the objects that the destination "s3" writes, for events in
-- the Defender format. Put your bucket and prefix in for my-logs/yelloweye (twice).
--
-- Nothing has to be loaded and no crawler is needed: the partitions follow from the names of the
-- directories (partition projection). A query should name dt, and hour if it can: Athena then reads
-- those directories only, and bills for what it reads.
CREATE EXTERNAL TABLE yelloweye (
  TimeGenerated string, DeviceName string, DeviceId string, SensorBootId string, SensorVersion string,
  ActionType string, ReportId bigint, FileName string, FolderPath string, SHA256 string, FileSize bigint,
  FileMode string, PreviousFileName string, PreviousFolderPath string, ProcessId bigint, ProcessCommandLine string,
  ProcessCreationTime string, ProcessUniqueId string, ProcessComm string, ExecPath string,
  ProcessCurrentDirectory string, ProcessTty string, IsMemfdExec boolean, IsLoaderExec boolean, AccountName string,
  AccountUid bigint, LoginUid bigint, LoginSessionId bigint, LogonType string, ContainerId string, UnitName string,
  InitiatingProcessFileName string, InitiatingProcessFolderPath string, InitiatingProcessSHA256 string,
  InitiatingProcessId bigint, InitiatingProcessCommandLine string, InitiatingProcessCreationTime string,
  InitiatingProcessUniqueId string, InitiatingProcessAccountName string, InitiatingProcessParentId bigint,
  InitiatingProcessParentFileName string, RemoteIP string, RemotePort int, RemoteUrl string, LocalIP string,
  LocalPort int, Protocol string, AdditionalFields string
)
PARTITIONED BY (dt string, hour int)
ROW FORMAT SERDE 'org.openx.data.jsonserde.JsonSerDe'
WITH SERDEPROPERTIES ('ignore.malformed.json' = 'true')
LOCATION 's3://my-logs/yelloweye/'
TBLPROPERTIES (
  'projection.enabled' = 'true',
  'projection.dt.type' = 'date', 'projection.dt.format' = 'yyyy-MM-dd', 'projection.dt.range' = '2026-01-01,NOW',
  'projection.hour.type' = 'integer', 'projection.hour.range' = '0,23', 'projection.hour.digits' = '2',
  'storage.location.template' = 's3://my-logs/yelloweye/dt=${dt}/hour=${hour}/'
);

-- Programs started from a directory everybody can write to. AdditionalFields is JSON in a string.
SELECT from_iso8601_timestamp(TimeGenerated) AS time, DeviceName, AccountName, FolderPath, ProcessCommandLine,
       InitiatingProcessFileName, json_extract_scalar(AdditionalFields, '$.ScriptPath') AS script
FROM yelloweye
WHERE dt = '2026-12-24' AND ActionType = 'ProcessCreated'
  AND regexp_like(FolderPath, '^(/tmp|/var/tmp|/dev/shm)/')
ORDER BY TimeGenerated;
