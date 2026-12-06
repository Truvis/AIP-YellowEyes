# Sensor cost: reference sensor ref-0.2.0, final build

Kernel 6.18.44-fc-v726, 2 CPUs, median of 3 rounds.

| Configuration | Workload | ns/op | vs no sensor | added ns/op | sensor CPU s per 1M ops | events written | kernel submitted | ring-full drops | rate limited |
|---|---|---|---|---|---|---|---|---|---|
| no sensor | null | 115 | x1.000 | 0 |  |  |  |  |  |
| no sensor | read | 149 | x1.000 | 0 |  |  |  |  |  |
| no sensor | open | 615 | x1.000 | 0 |  |  |  |  |  |
| no sensor | opencreat | 717 | x1.000 | 0 |  |  |  |  |  |
| no sensor | create | 12600 | x1.000 | 0 |  |  |  |  |  |
| no sensor | connect | 11798 | x1.000 | 0 |  |  |  |  |  |
| no sensor | fork | 109130 | x1.000 | 0 |  |  |  |  |  |
| no sensor | exec | 1024395 | x1.000 | 0 |  |  |  |  |  |
| process | null | 124 | x1.074 | 8 | 0.00 | 8 | 81 | 0 | 0 |
| process | read | 150 | x1.005 | 1 | 0.00 | 8 | 81 | 0 | 0 |
| process | open | 674 | x1.095 | 59 | 0.00 | 8 | 81 | 0 | 0 |
| process | opencreat | 751 | x1.048 | 34 | 0.00 | 8 | 81 | 0 | 0 |
| process | create | 4882 | x0.387 | -7718 | 0.00 | 26 | 108 | 0 | 0 |
| process | connect | 10943 | x0.928 | -855 | 0.00 | 8 | 81 | 0 | 0 |
| process | fork | 112275 | x1.029 | 3145 | 2.22 | 9008 | 18081 | 0 | 0 |
| process | exec | 1023450 | x0.999 | -945 | 7.78 | 18008 | 27081 | 0 | 0 |
| process+network | null | 136 | x1.182 | 21 | 0.00 | 8 | 81 | 0 | 0 |
| process+network | read | 172 | x1.153 | 23 | 0.00 | 8 | 80 | 0 | 0 |
| process+network | open | 696 | x1.131 | 80 | 0.00 | 8 | 80 | 0 | 0 |
| process+network | opencreat | 859 | x1.198 | 142 | 0.01 | 8 | 80 | 0 | 0 |
| process+network | create | 5721 | x0.454 | -6879 | 0.00 | 8 | 80 | 0 | 0 |
| process+network | connect | 12118 | x1.027 | 320 | 3.00 | 120011 | 120083 | 0 | 0 |
| process+network | fork | 112024 | x1.027 | 2895 | 2.22 | 9008 | 18080 | 0 | 0 |
| process+network | exec | 1021801 | x0.997 | -2594 | 8.89 | 18008 | 27080 | 0 | 0 |
| all modules (default) | null | 128 | x1.107 | 12 | 0.00 | 9 | 83 | 0 | 0 |
| all modules (default) | read | 166 | x1.110 | 16 | 0.00 | 9 | 83 | 0 | 0 |
| all modules (default) | open | 709 | x1.152 | 94 | 0.00 | 19 | 95 | 0 | 0 |
| all modules (default) | opencreat | 797 | x1.112 | 80 | 0.01 | 9 | 85 | 0 | 0 |
| all modules (default) | create | 5231 | x0.415 | -7369 | 0.07 | 6793 | 6867 | 0 | 593221 |
| all modules (default) | connect | 12152 | x1.030 | 354 | 2.83 | 120012 | 120088 | 0 | 0 |
| all modules (default) | fork | 112288 | x1.029 | 3159 | 3.33 | 9009 | 18085 | 0 | 0 |
| all modules (default) | exec | 1029158 | x1.005 | 4763 | 8.89 | 18014 | 27090 | 0 | 0 |
| all modules, no rate limit | null | 107 | x0.930 | -8 | 0.00 | 9 | 85 | 0 | 0 |
| all modules, no rate limit | read | 152 | x1.021 | 3 | 0.00 | 9 | 85 | 0 | 0 |
| all modules, no rate limit | open | 760 | x1.235 | 145 | 0.00 | 9 | 85 | 0 | 0 |
| all modules, no rate limit | opencreat | 764 | x1.065 | 47 | 0.00 | 9 | 85 | 0 | 0 |
| all modules, no rate limit | create | 8340 | x0.662 | -4260 | 3.80 | 600009 | 600084 | 0 | 0 |
| all modules, no rate limit | connect | 11749 | x0.996 | -50 | 3.83 | 120012 | 120088 | 0 | 0 |
| all modules, no rate limit | fork | 114675 | x1.051 | 5545 | 3.33 | 9009 | 18085 | 0 | 0 |
| all modules, no rate limit | exec | 1032585 | x1.008 | 8190 | 7.78 | 18013 | 27089 | 0 | 0 |
| all modules, no rate limit, --verify-entry | null | 147 | x1.271 | 31 | 0.00 | 9 | 85 | 0 | 0 |
| all modules, no rate limit, --verify-entry | read | 167 | x1.117 | 18 | 0.00 | 9 | 85 | 0 | 0 |
| all modules, no rate limit, --verify-entry | open | 748 | x1.215 | 132 | 0.01 | 9 | 85 | 0 | 0 |
| all modules, no rate limit, --verify-entry | opencreat | 831 | x1.159 | 114 | 0.00 | 9 | 85 | 0 | 0 |
| all modules, no rate limit, --verify-entry | create | 6270 | x0.498 | -6330 | 3.47 | 600009 | 600085 | 0 | 0 |
| all modules, no rate limit, --verify-entry | connect | 11624 | x0.985 | -174 | 3.17 | 120012 | 120088 | 0 | 0 |
| all modules, no rate limit, --verify-entry | fork | 110139 | x1.009 | 1009 | 2.22 | 9009 | 18085 | 0 | 0 |
| all modules, no rate limit, --verify-entry | exec | 1010770 | x0.987 | -13625 | 12.22 | 18011 | 27087 | 0 | 0 |
| all modules, wake per record | null | 134 | x1.162 | 19 | 0.00 | 9 | 85 | 0 | 0 |
| all modules, wake per record | read | 166 | x1.115 | 17 | 0.00 | 9 | 85 | 0 | 0 |
| all modules, wake per record | open | 703 | x1.142 | 88 | 0.00 | 9 | 85 | 0 | 0 |
| all modules, wake per record | opencreat | 850 | x1.185 | 133 | 0.00 | 9 | 85 | 0 | 0 |
| all modules, wake per record | create | 14246 | x1.131 | 1645 | 8.60 | 600011 | 600087 | 0 | 0 |
| all modules, wake per record | connect | 23600 | x2.000 | 11802 | 17.00 | 120012 | 120088 | 0 | 0 |
| all modules, wake per record | fork | 132546 | x1.215 | 23416 | 72.22 | 9009 | 18085 | 0 | 0 |
| all modules, wake per record | exec | 1176859 | x1.149 | 152464 | 233.33 | 18011 | 27087 | 0 | 0 |

## Kernel program run time (kernel.bpf_stats_enabled=1; includes about 20 to 40 ns of timing overhead per run)

| Configuration | Workload | Program | Runs | Average ns per run | Verifier instructions | JIT bytes |
|---|---|---|---|---|---|---|
| process | null | cw_exec | 2 | 5114 | 18669 | 3980 |
| process | null | cw_exit | 2 | 2338 | 159 | 736 |
| process | null | cw_fork | 2 | 1462 | 186 | 880 |
| process | read | cw_exec | 2 | 4889 | 18669 | 3980 |
| process | read | cw_exit | 2 | 2164 | 159 | 736 |
| process | read | cw_fork | 2 | 1930 | 186 | 880 |
| process | open | cw_exec | 2 | 6607 | 18669 | 3980 |
| process | open | cw_exit | 2 | 1890 | 159 | 736 |
| process | open | cw_fork | 2 | 2137 | 186 | 880 |
| process | opencreat | cw_exec | 2 | 4639 | 18669 | 3980 |
| process | opencreat | cw_exit | 2 | 1874 | 159 | 736 |
| process | opencreat | cw_fork | 2 | 1886 | 186 | 880 |
| process | create | cw_exec | 2 | 3546 | 18669 | 3980 |
| process | create | cw_exit | 2 | 1836 | 159 | 736 |
| process | create | cw_fork | 2 | 1569 | 186 | 880 |
| process | connect | cw_exec | 2 | 4476 | 18669 | 3980 |
| process | connect | cw_exit | 2 | 7506 | 159 | 736 |
| process | connect | cw_fork | 2 | 1864 | 186 | 880 |
| process | fork | cw_exec | 2 | 3968 | 18669 | 3980 |
| process | fork | cw_exit | 3002 | 500 | 159 | 736 |
| process | fork | cw_fork | 3003 | 603 | 186 | 880 |
| process | exec | cw_exec | 3002 | 2679 | 18669 | 3980 |
| process | exec | cw_exit | 3002 | 821 | 159 | 736 |
| process | exec | cw_fork | 3003 | 1274 | 186 | 880 |
| process+network | null | cw_exec | 2 | 4370 | 18669 | 3980 |
| process+network | null | cw_exit | 3 | 2363 | 159 | 736 |
| process+network | null | cw_fork | 2 | 1722 | 186 | 880 |
| process+network | null | cw_sys_exit | 3000396 | 32 | 148880 | 22782 |
| process+network | read | cw_exec | 2 | 4418 | 18669 | 3980 |
| process+network | read | cw_exit | 2 | 1935 | 159 | 736 |
| process+network | read | cw_fork | 2 | 1771 | 186 | 880 |
| process+network | read | cw_sys_exit | 2000379 | 35 | 148880 | 22782 |
| process+network | open | cw_exec | 2 | 4844 | 18669 | 3980 |
| process+network | open | cw_exit | 2 | 1800 | 159 | 736 |
| process+network | open | cw_fork | 2 | 1322 | 186 | 880 |
| process+network | open | cw_sys_exit | 1000466 | 33 | 148880 | 22782 |
| process+network | opencreat | cw_exec | 2 | 5087 | 18669 | 3980 |
| process+network | opencreat | cw_exit | 2 | 1970 | 159 | 736 |
| process+network | opencreat | cw_fork | 2 | 1756 | 186 | 880 |
| process+network | opencreat | cw_sys_exit | 1000366 | 40 | 148880 | 22782 |
| process+network | create | cw_exec | 2 | 4910 | 18669 | 3980 |
| process+network | create | cw_exit | 3 | 1614 | 159 | 736 |
| process+network | create | cw_fork | 2 | 1442 | 186 | 880 |
| process+network | create | cw_sys_exit | 300384 | 49 | 148880 | 22782 |
| process+network | connect | cw_exec | 2 | 5348 | 18669 | 3980 |
| process+network | connect | cw_exit | 2 | 988 | 159 | 736 |
| process+network | connect | cw_fork | 2 | 1022 | 186 | 880 |
| process+network | connect | cw_sys_exit | 101962 | 114 | 148880 | 22782 |
| process+network | connect | cw_tcp_state | 200002 | 101 | 814 | 1879 |
| process+network | fork | cw_exec | 2 | 5139 | 18669 | 3980 |
| process+network | fork | cw_exit | 3002 | 567 | 159 | 736 |
| process+network | fork | cw_fork | 3004 | 573 | 186 | 880 |
| process+network | fork | cw_sys_exit | 12561 | 140 | 148880 | 22782 |
| process+network | fork | cw_tcp_state | 11 | 950 | 814 | 1879 |
| process+network | exec | cw_exec | 3002 | 2757 | 18669 | 3980 |
| process+network | exec | cw_exit | 3002 | 771 | 159 | 736 |
| process+network | exec | cw_fork | 3002 | 1195 | 186 | 880 |
| process+network | exec | cw_sys_exit | 163107 | 64 | 148880 | 22782 |
| all modules (default) | null | cw_exec | 2 | 4906 | 18669 | 3980 |
| all modules (default) | null | cw_exit | 2 | 1900 | 159 | 736 |
| all modules (default) | null | cw_fork | 2 | 1332 | 186 | 880 |
| all modules (default) | null | cw_sys_exit | 3000369 | 32 | 148880 | 22782 |
| all modules (default) | read | cw_exec | 2 | 4708 | 18669 | 3980 |
| all modules (default) | read | cw_exit | 2 | 1920 | 159 | 736 |
| all modules (default) | read | cw_fork | 2 | 1305 | 186 | 880 |
| all modules (default) | read | cw_sys_exit | 2000371 | 31 | 148880 | 22782 |
| all modules (default) | open | cw_exec | 2 | 5237 | 18669 | 3980 |
| all modules (default) | open | cw_exit | 2 | 2316 | 159 | 736 |
| all modules (default) | open | cw_fork | 2 | 1710 | 186 | 880 |
| all modules (default) | open | cw_sys_exit | 1001165 | 33 | 148880 | 22782 |
| all modules (default) | opencreat | cw_exec | 2 | 4102 | 18669 | 3980 |
| all modules (default) | opencreat | cw_exit | 2 | 1434 | 159 | 736 |
| all modules (default) | opencreat | cw_fork | 3 | 1462 | 186 | 880 |
| all modules (default) | opencreat | cw_sys_exit | 1001679 | 51 | 148880 | 22782 |
| all modules (default) | create | cw_exec | 2 | 3781 | 18669 | 3980 |
| all modules (default) | create | cw_exit | 2 | 1038 | 159 | 736 |
| all modules (default) | create | cw_fork | 2 | 1783 | 186 | 880 |
| all modules (default) | create | cw_sys_exit | 300562 | 81 | 148880 | 22782 |
| all modules (default) | connect | cw_exec | 2 | 3614 | 18669 | 3980 |
| all modules (default) | connect | cw_exit | 2 | 978 | 159 | 736 |
| all modules (default) | connect | cw_fork | 3 | 1184 | 186 | 880 |
| all modules (default) | connect | cw_sys_exit | 101861 | 90 | 148880 | 22782 |
| all modules (default) | connect | cw_tcp_state | 200002 | 73 | 814 | 1879 |
| all modules (default) | fork | cw_exec | 2 | 4149 | 18669 | 3980 |
| all modules (default) | fork | cw_exit | 3002 | 622 | 159 | 736 |
| all modules (default) | fork | cw_fork | 3002 | 669 | 186 | 880 |
| all modules (default) | fork | cw_sys_exit | 12598 | 127 | 148880 | 22782 |
| all modules (default) | exec | cw_exec | 3002 | 2618 | 18669 | 3980 |
| all modules (default) | exec | cw_exit | 3002 | 674 | 159 | 736 |
| all modules (default) | exec | cw_fork | 3003 | 1159 | 186 | 880 |
| all modules (default) | exec | cw_sys_exit | 163378 | 68 | 148880 | 22782 |
| all modules, no rate limit | null | cw_exec | 2 | 5390 | 18669 | 3980 |
| all modules, no rate limit | null | cw_exit | 2 | 1960 | 159 | 736 |
| all modules, no rate limit | null | cw_fork | 2 | 1514 | 186 | 880 |
| all modules, no rate limit | null | cw_sys_exit | 3000480 | 33 | 148880 | 22782 |
| all modules, no rate limit | read | cw_exec | 2 | 4577 | 18669 | 3980 |
| all modules, no rate limit | read | cw_exit | 2 | 1844 | 159 | 736 |
| all modules, no rate limit | read | cw_fork | 2 | 1778 | 186 | 880 |
| all modules, no rate limit | read | cw_sys_exit | 2000373 | 30 | 148880 | 22782 |
| all modules, no rate limit | open | cw_exec | 2 | 4698 | 18669 | 3980 |
| all modules, no rate limit | open | cw_exit | 2 | 1840 | 159 | 736 |
| all modules, no rate limit | open | cw_fork | 3 | 1599 | 186 | 880 |
| all modules, no rate limit | open | cw_sys_exit | 1000537 | 34 | 148880 | 22782 |
| all modules, no rate limit | opencreat | cw_exec | 2 | 6101 | 18669 | 3980 |
| all modules, no rate limit | opencreat | cw_exit | 3 | 1880 | 159 | 736 |
| all modules, no rate limit | opencreat | cw_fork | 2 | 1520 | 186 | 880 |
| all modules, no rate limit | opencreat | cw_sys_exit | 1000400 | 51 | 148880 | 22782 |
| all modules, no rate limit | create | cw_exec | 2 | 4812 | 18669 | 3980 |
| all modules, no rate limit | create | cw_exit | 2 | 1261 | 159 | 736 |
| all modules, no rate limit | create | cw_fork | 3 | 1244 | 186 | 880 |
| all modules, no rate limit | create | cw_sys_exit | 310096 | 348 | 148880 | 22782 |
| all modules, no rate limit | connect | cw_exec | 2 | 5207 | 18669 | 3980 |
| all modules, no rate limit | connect | cw_exit | 3 | 1092 | 159 | 736 |
| all modules, no rate limit | connect | cw_fork | 3 | 1167 | 186 | 880 |
| all modules, no rate limit | connect | cw_sys_exit | 102057 | 136 | 148880 | 22782 |
| all modules, no rate limit | connect | cw_tcp_state | 200002 | 103 | 814 | 1879 |
| all modules, no rate limit | fork | cw_exec | 2 | 4069 | 18669 | 3980 |
| all modules, no rate limit | fork | cw_exit | 3002 | 488 | 159 | 736 |
| all modules, no rate limit | fork | cw_fork | 3002 | 557 | 186 | 880 |
| all modules, no rate limit | fork | cw_sys_exit | 12608 | 128 | 148880 | 22782 |
| all modules, no rate limit | fork | cw_tcp_state | 4 | 2484 | 814 | 1879 |
| all modules, no rate limit | exec | cw_exec | 3002 | 2693 | 18669 | 3980 |
| all modules, no rate limit | exec | cw_exit | 3002 | 719 | 159 | 736 |
| all modules, no rate limit | exec | cw_fork | 3003 | 1174 | 186 | 880 |
| all modules, no rate limit | exec | cw_sys_exit | 166245 | 67 | 148880 | 22782 |
| all modules, no rate limit, --verify-entry | null | cw_exec | 2 | 4492 | 18669 | 3980 |
| all modules, no rate limit, --verify-entry | null | cw_exit | 2 | 1893 | 159 | 736 |
| all modules, no rate limit, --verify-entry | null | cw_fork | 2 | 1809 | 186 | 880 |
| all modules, no rate limit, --verify-entry | null | cw_sys_enter | 3000533 | 34 | 83 | 201 |
| all modules, no rate limit, --verify-entry | null | cw_sys_exit | 3000533 | 33 | 148880 | 22782 |
| all modules, no rate limit, --verify-entry | read | cw_exec | 2 | 4306 | 18669 | 3980 |
| all modules, no rate limit, --verify-entry | read | cw_exit | 2 | 1876 | 159 | 736 |
| all modules, no rate limit, --verify-entry | read | cw_fork | 2 | 2002 | 186 | 880 |
| all modules, no rate limit, --verify-entry | read | cw_sys_enter | 2000388 | 34 | 83 | 201 |
| all modules, no rate limit, --verify-entry | read | cw_sys_exit | 2000388 | 33 | 148880 | 22782 |
| all modules, no rate limit, --verify-entry | open | cw_exec | 2 | 4272 | 18669 | 3980 |
| all modules, no rate limit, --verify-entry | open | cw_exit | 2 | 2044 | 159 | 736 |
| all modules, no rate limit, --verify-entry | open | cw_fork | 2 | 1680 | 186 | 880 |
| all modules, no rate limit, --verify-entry | open | cw_sys_enter | 1000395 | 26 | 83 | 201 |
| all modules, no rate limit, --verify-entry | open | cw_sys_exit | 1000395 | 28 | 148880 | 22782 |
| all modules, no rate limit, --verify-entry | opencreat | cw_exec | 2 | 5055 | 18669 | 3980 |
| all modules, no rate limit, --verify-entry | opencreat | cw_exit | 2 | 1598 | 159 | 736 |
| all modules, no rate limit, --verify-entry | opencreat | cw_fork | 2 | 2114 | 186 | 880 |
| all modules, no rate limit, --verify-entry | opencreat | cw_sys_enter | 1000449 | 32 | 83 | 201 |
| all modules, no rate limit, --verify-entry | opencreat | cw_sys_exit | 1000449 | 55 | 148880 | 22782 |
| all modules, no rate limit, --verify-entry | create | cw_exec | 2 | 15880 | 18669 | 3980 |
| all modules, no rate limit, --verify-entry | create | cw_exit | 2 | 906 | 159 | 736 |
| all modules, no rate limit, --verify-entry | create | cw_fork | 4 | 1109 | 186 | 880 |
| all modules, no rate limit, --verify-entry | create | cw_sys_enter | 310210 | 38 | 83 | 201 |
| all modules, no rate limit, --verify-entry | create | cw_sys_exit | 310210 | 339 | 148880 | 22782 |
| all modules, no rate limit, --verify-entry | connect | cw_exec | 2 | 4528 | 18669 | 3980 |
| all modules, no rate limit, --verify-entry | connect | cw_exit | 2 | 944 | 159 | 736 |
| all modules, no rate limit, --verify-entry | connect | cw_fork | 3 | 1235 | 186 | 880 |
| all modules, no rate limit, --verify-entry | connect | cw_sys_enter | 103049 | 38 | 83 | 201 |
| all modules, no rate limit, --verify-entry | connect | cw_sys_exit | 103049 | 103 | 148880 | 22782 |
| all modules, no rate limit, --verify-entry | connect | cw_tcp_state | 200002 | 88 | 814 | 1879 |
| all modules, no rate limit, --verify-entry | fork | cw_exec | 2 | 4034 | 18669 | 3980 |
| all modules, no rate limit, --verify-entry | fork | cw_exit | 3002 | 597 | 159 | 736 |
| all modules, no rate limit, --verify-entry | fork | cw_fork | 3002 | 610 | 186 | 880 |
| all modules, no rate limit, --verify-entry | fork | cw_sys_enter | 12548 | 95 | 83 | 201 |
| all modules, no rate limit, --verify-entry | fork | cw_sys_exit | 12548 | 108 | 148880 | 22782 |
| all modules, no rate limit, --verify-entry | exec | cw_exec | 3002 | 2729 | 18669 | 3980 |
| all modules, no rate limit, --verify-entry | exec | cw_exit | 3002 | 755 | 159 | 736 |
| all modules, no rate limit, --verify-entry | exec | cw_fork | 3004 | 1151 | 186 | 880 |
| all modules, no rate limit, --verify-entry | exec | cw_sys_enter | 163411 | 51 | 83 | 201 |
| all modules, no rate limit, --verify-entry | exec | cw_sys_exit | 163411 | 56 | 148880 | 22782 |
| all modules, wake per record | null | cw_exec | 2 | 29011 | 18669 | 3980 |
| all modules, wake per record | null | cw_exit | 2 | 14128 | 159 | 736 |
| all modules, wake per record | null | cw_fork | 2 | 12525 | 186 | 880 |
| all modules, wake per record | null | cw_sys_exit | 3000604 | 33 | 148880 | 22782 |
| all modules, wake per record | read | cw_exec | 2 | 18288 | 18669 | 3980 |
| all modules, wake per record | read | cw_exit | 2 | 13842 | 159 | 736 |
| all modules, wake per record | read | cw_fork | 2 | 13563 | 186 | 880 |
| all modules, wake per record | read | cw_sys_exit | 2000499 | 32 | 148880 | 22782 |
| all modules, wake per record | open | cw_exec | 2 | 36700 | 18669 | 3980 |
| all modules, wake per record | open | cw_exit | 2 | 15409 | 159 | 736 |
| all modules, wake per record | open | cw_fork | 2 | 12614 | 186 | 880 |
| all modules, wake per record | open | cw_sys_exit | 1000540 | 36 | 148880 | 22782 |
| all modules, wake per record | opencreat | cw_exec | 2 | 21366 | 18669 | 3980 |
| all modules, wake per record | opencreat | cw_exit | 2 | 18979 | 159 | 736 |
| all modules, wake per record | opencreat | cw_fork | 2 | 13358 | 186 | 880 |
| all modules, wake per record | opencreat | cw_sys_exit | 1000421 | 54 | 148880 | 22782 |
| all modules, wake per record | create | cw_exec | 2 | 15212 | 18669 | 3980 |
| all modules, wake per record | create | cw_exit | 2 | 12056 | 159 | 736 |
| all modules, wake per record | create | cw_fork | 2 | 19992 | 186 | 880 |
| all modules, wake per record | create | cw_sys_exit | 802430 | 857 | 148880 | 22782 |
| all modules, wake per record | connect | cw_exec | 2 | 32954 | 18669 | 3980 |
| all modules, wake per record | connect | cw_exit | 2 | 16020 | 159 | 736 |
| all modules, wake per record | connect | cw_fork | 3 | 7415 | 186 | 880 |
| all modules, wake per record | connect | cw_sys_exit | 349449 | 339 | 148880 | 22782 |
| all modules, wake per record | connect | cw_tcp_state | 200002 | 915 | 814 | 1879 |
| all modules, wake per record | fork | cw_exec | 2 | 45334 | 18669 | 3980 |
| all modules, wake per record | fork | cw_exit | 3002 | 11704 | 159 | 736 |
| all modules, wake per record | fork | cw_fork | 3002 | 14735 | 186 | 880 |
| all modules, wake per record | fork | cw_sys_exit | 60293 | 86 | 148880 | 22782 |
| all modules, wake per record | exec | cw_exec | 3002 | 20676 | 18669 | 3980 |
| all modules, wake per record | exec | cw_exit | 3003 | 19723 | 159 | 736 |
| all modules, wake per record | exec | cw_fork | 3004 | 18630 | 186 | 880 |
| all modules, wake per record | exec | cw_sys_exit | 252609 | 68 | 148880 | 22782 |
