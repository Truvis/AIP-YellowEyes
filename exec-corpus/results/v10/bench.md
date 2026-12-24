| Load | Build | Lowest, ns | Median, ns |
|---|---|---|---|
| null | v9 | 35 | 41 |
| null | v10 | 35 | 41 |
| open | v9 | 37 | 39 |
| open | v10 | 89 | 100 |
| opencreat | v9 | 60 | 70 |
| opencreat | v10 | 131 | 150 |

From the start of `yelloweyed` to the first heartbeat, five starts each, in milliseconds (UDP events off for v10, because this kernel refuses their programs and v9 has none):

| Build | Five starts |
|---|---|
| v9 | 140, 135, 140, 141, 139 |
| v10 | 254, 249, 259, 255, 250 |
| v10 with UDP events on: the loader looks for the refused program | 959, 976, 1018, 1002, 973 |
