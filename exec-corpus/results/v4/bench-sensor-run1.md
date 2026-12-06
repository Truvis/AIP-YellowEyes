# Sensor cost: reference sensor ref-0.2.0, final build

Kernel 6.18.44-fc-v726, 2 CPUs, median of 3 rounds.

| Configuration | Workload | ns/op | vs no sensor | added ns/op | sensor CPU s per 1M ops | events written | kernel submitted | ring-full drops | rate limited |
|---|---|---|---|---|---|---|---|---|---|
| no sensor | null | 108 | x1.000 | 0 |  |  |  |  |  |
| no sensor | read | 141 | x1.000 | 0 |  |  |  |  |  |
| no sensor | open | 683 | x1.000 | 0 |  |  |  |  |  |
| no sensor | opencreat | 727 | x1.000 | 0 |  |  |  |  |  |
| no sensor | create | 9310 | x1.000 | 0 |  |  |  |  |  |
| no sensor | connect | 9655 | x1.000 | 0 |  |  |  |  |  |
| no sensor | fork | 115172 | x1.000 | 0 |  |  |  |  |  |
| no sensor | exec | 1029007 | x1.000 | 0 |  |  |  |  |  |
| process | null | 115 | x1.071 | 8 | 0.00 | 8 | 79 | 0 | 0 |
| process | read | 143 | x1.013 | 2 | 0.00 | 8 | 79 | 0 | 0 |
| process | open | 681 | x0.996 | -3 | 0.00 | 8 | 79 | 0 | 0 |
| process | opencreat | 675 | x0.929 | -52 | 0.00 | 8 | 79 | 0 | 0 |
| process | create | 5722 | x0.615 | -3588 | 0.00 | 15 | 89 | 0 | 0 |
| process | connect | 10636 | x1.102 | 980 | 0.00 | 8 | 79 | 0 | 0 |
| process | fork | 122630 | x1.065 | 7458 | 2.22 | 9008 | 18079 | 0 | 0 |
| process | exec | 994256 | x0.966 | -34752 | 10.00 | 18008 | 27079 | 0 | 0 |
| process+network | null | 128 | x1.191 | 21 | 0.00 | 39 | 118 | 0 | 0 |
| process+network | read | 159 | x1.128 | 18 | 0.00 | 8 | 79 | 0 | 0 |
| process+network | open | 737 | x1.078 | 54 | 0.00 | 8 | 79 | 0 | 0 |
| process+network | opencreat | 794 | x1.093 | 67 | 0.00 | 15 | 88 | 0 | 0 |
| process+network | create | 5441 | x0.584 | -3869 | 0.00 | 9 | 82 | 0 | 0 |
| process+network | connect | 11898 | x1.232 | 2243 | 3.67 | 120011 | 120083 | 0 | 0 |
| process+network | fork | 110118 | x0.956 | -5054 | 2.22 | 9008 | 18080 | 0 | 0 |
| process+network | exec | 1028662 | x1.000 | -345 | 7.78 | 18008 | 27080 | 0 | 0 |
| all modules (default) | null | 119 | x1.104 | 11 | 0.00 | 9 | 83 | 0 | 0 |
| all modules (default) | read | 156 | x1.108 | 15 | 0.00 | 9 | 83 | 0 | 0 |
| all modules (default) | open | 714 | x1.044 | 30 | 0.00 | 9 | 83 | 0 | 0 |
| all modules (default) | opencreat | 780 | x1.072 | 52 | 0.00 | 11 | 85 | 0 | 0 |
| all modules (default) | create | 4766 | x0.512 | -4544 | 0.03 | 6857 | 6929 | 0 | 593157 |
| all modules (default) | connect | 13133 | x1.360 | 3478 | 2.83 | 120012 | 120086 | 0 | 0 |
| all modules (default) | fork | 107400 | x0.933 | -7772 | 3.33 | 9009 | 18083 | 0 | 0 |
| all modules (default) | exec | 1013603 | x0.985 | -15404 | 7.78 | 18009 | 27083 | 0 | 0 |
| all modules, no rate limit | null | 128 | x1.186 | 20 | 0.00 | 9 | 83 | 0 | 0 |
| all modules, no rate limit | read | 141 | x1.001 | 0 | 0.00 | 9 | 83 | 0 | 0 |
| all modules, no rate limit | open | 546 | x0.800 | -137 | 0.00 | 9 | 83 | 0 | 0 |
| all modules, no rate limit | opencreat | 717 | x0.986 | -10 | 0.00 | 9 | 83 | 0 | 0 |
| all modules, no rate limit | create | 6771 | x0.727 | -2539 | 3.87 | 600009 | 600083 | 0 | 0 |
| all modules, no rate limit | connect | 11650 | x1.207 | 1994 | 3.17 | 120012 | 120087 | 0 | 0 |
| all modules, no rate limit | fork | 113285 | x0.984 | -1887 | 3.33 | 9009 | 18084 | 0 | 0 |
| all modules, no rate limit | exec | 999821 | x0.972 | -29186 | 8.89 | 18009 | 27084 | 0 | 0 |
| all modules, no rate limit, --verify-entry | null | 124 | x1.153 | 16 | 0.00 | 9 | 84 | 0 | 0 |
| all modules, no rate limit, --verify-entry | read | 165 | x1.169 | 24 | 0.00 | 9 | 84 | 0 | 0 |
| all modules, no rate limit, --verify-entry | open | 629 | x0.920 | -54 | 0.00 | 9 | 84 | 0 | 0 |
| all modules, no rate limit, --verify-entry | opencreat | 768 | x1.056 | 41 | 0.00 | 9 | 84 | 0 | 0 |
| all modules, no rate limit, --verify-entry | create | 6210 | x0.667 | -3100 | 3.43 | 600009 | 600084 | 0 | 0 |
| all modules, no rate limit, --verify-entry | connect | 14554 | x1.507 | 4898 | 3.67 | 120012 | 120087 | 0 | 0 |
| all modules, no rate limit, --verify-entry | fork | 115038 | x0.999 | -134 | 4.44 | 9009 | 18084 | 0 | 0 |
| all modules, no rate limit, --verify-entry | exec | 1049392 | x1.020 | 20385 | 8.89 | 18009 | 27084 | 0 | 0 |
| all modules, wake per record | null | 123 | x1.138 | 15 | 0.00 | 9 | 84 | 0 | 0 |
| all modules, wake per record | read | 162 | x1.147 | 21 | 0.00 | 9 | 84 | 0 | 0 |
| all modules, wake per record | open | 682 | x0.999 | -1 | 0.00 | 9 | 84 | 0 | 0 |
| all modules, wake per record | opencreat | 679 | x0.934 | -48 | 0.00 | 11 | 86 | 0 | 0 |
| all modules, wake per record | create | 15250 | x1.638 | 5940 | 12.03 | 600009 | 600084 | 0 | 0 |
| all modules, wake per record | connect | 25066 | x2.596 | 15411 | 17.17 | 120012 | 120087 | 0 | 0 |
| all modules, wake per record | fork | 139009 | x1.207 | 23837 | 67.78 | 9009 | 18085 | 0 | 0 |
| all modules, wake per record | exec | 1151040 | x1.119 | 122033 | 227.78 | 18009 | 27085 | 0 | 0 |

## Kernel program run time (kernel.bpf_stats_enabled=1; includes about 20 to 40 ns of timing overhead per run)

| Configuration | Workload | Program | Runs | Average ns per run | Verifier instructions | JIT bytes |
|---|---|---|---|---|---|---|
| process | null | cw_exec | 2 | 3916 | 18669 | 3980 |
| process | null | cw_exit | 2 | 1782 | 159 | 736 |
| process | null | cw_fork | 3 | 1611 | 186 | 880 |
| process | read | cw_exec | 2 | 4628 | 18669 | 3980 |
| process | read | cw_exit | 2 | 1666 | 159 | 736 |
| process | read | cw_fork | 2 | 1735 | 186 | 880 |
| process | open | cw_exec | 2 | 4621 | 18669 | 3980 |
| process | open | cw_exit | 2 | 1951 | 159 | 736 |
| process | open | cw_fork | 2 | 2061 | 186 | 880 |
| process | opencreat | cw_exec | 2 | 5204 | 18669 | 3980 |
| process | opencreat | cw_exit | 2 | 2186 | 159 | 736 |
| process | opencreat | cw_fork | 2 | 1775 | 186 | 880 |
| process | create | cw_exec | 2 | 4952 | 18669 | 3980 |
| process | create | cw_exit | 2 | 2130 | 159 | 736 |
| process | create | cw_fork | 2 | 1798 | 186 | 880 |
| process | connect | cw_exec | 2 | 4394 | 18669 | 3980 |
| process | connect | cw_exit | 2 | 2181 | 159 | 736 |
| process | connect | cw_fork | 2 | 2049 | 186 | 880 |
| process | fork | cw_exec | 2 | 4150 | 18669 | 3980 |
| process | fork | cw_exit | 3002 | 648 | 159 | 736 |
| process | fork | cw_fork | 3002 | 704 | 186 | 880 |
| process | exec | cw_exec | 3002 | 2706 | 18669 | 3980 |
| process | exec | cw_exit | 3002 | 754 | 159 | 736 |
| process | exec | cw_fork | 3003 | 1220 | 186 | 880 |
| process+network | null | cw_exec | 2 | 4462 | 18669 | 3980 |
| process+network | null | cw_exit | 2 | 1823 | 159 | 736 |
| process+network | null | cw_fork | 2 | 1792 | 186 | 880 |
| process+network | null | cw_sys_exit | 3000375 | 34 | 148880 | 22782 |
| process+network | read | cw_exec | 2 | 4371 | 18669 | 3980 |
| process+network | read | cw_exit | 2 | 1622 | 159 | 736 |
| process+network | read | cw_fork | 2 | 1836 | 186 | 880 |
| process+network | read | cw_sys_exit | 2000377 | 34 | 148880 | 22782 |
| process+network | open | cw_exec | 2 | 4108 | 18669 | 3980 |
| process+network | open | cw_exit | 2 | 2043 | 159 | 736 |
| process+network | open | cw_fork | 2 | 18384 | 186 | 880 |
| process+network | open | cw_sys_exit | 1000612 | 38 | 148880 | 22782 |
| process+network | opencreat | cw_exec | 2 | 4978 | 18669 | 3980 |
| process+network | opencreat | cw_exit | 2 | 2395 | 159 | 736 |
| process+network | opencreat | cw_fork | 2 | 1882 | 186 | 880 |
| process+network | opencreat | cw_sys_exit | 1000379 | 37 | 148880 | 22782 |
| process+network | create | cw_exec | 2 | 5078 | 18669 | 3980 |
| process+network | create | cw_exit | 2 | 1974 | 159 | 736 |
| process+network | create | cw_fork | 2 | 1718 | 186 | 880 |
| process+network | create | cw_sys_exit | 300454 | 43 | 148880 | 22782 |
| process+network | connect | cw_exec | 2 | 4736 | 18669 | 3980 |
| process+network | connect | cw_exit | 2 | 1202 | 159 | 736 |
| process+network | connect | cw_fork | 2 | 1294 | 186 | 880 |
| process+network | connect | cw_sys_exit | 101867 | 115 | 148880 | 22782 |
| process+network | connect | cw_tcp_state | 200002 | 88 | 814 | 1879 |
| process+network | fork | cw_exec | 2 | 3711 | 18669 | 3980 |
| process+network | fork | cw_exit | 3002 | 629 | 159 | 736 |
| process+network | fork | cw_fork | 3002 | 634 | 186 | 880 |
| process+network | fork | cw_sys_exit | 12715 | 115 | 148880 | 22782 |
| process+network | exec | cw_exec | 3002 | 2654 | 18669 | 3980 |
| process+network | exec | cw_exit | 3003 | 749 | 159 | 736 |
| process+network | exec | cw_fork | 3003 | 1179 | 186 | 880 |
| process+network | exec | cw_sys_exit | 163400 | 70 | 148880 | 22782 |
| all modules (default) | null | cw_exec | 2 | 19298 | 18669 | 3980 |
| all modules (default) | null | cw_exit | 2 | 1696 | 159 | 736 |
| all modules (default) | null | cw_fork | 3 | 1407 | 186 | 880 |
| all modules (default) | null | cw_sys_exit | 3000509 | 32 | 148880 | 22782 |
| all modules (default) | read | cw_exec | 2 | 4192 | 18669 | 3980 |
| all modules (default) | read | cw_exit | 2 | 1745 | 159 | 736 |
| all modules (default) | read | cw_fork | 2 | 1948 | 186 | 880 |
| all modules (default) | read | cw_sys_exit | 2000571 | 32 | 148880 | 22782 |
| all modules (default) | open | cw_exec | 2 | 4409 | 18669 | 3980 |
| all modules (default) | open | cw_exit | 2 | 1782 | 159 | 736 |
| all modules (default) | open | cw_fork | 3 | 1584 | 186 | 880 |
| all modules (default) | open | cw_sys_exit | 1000386 | 32 | 148880 | 22782 |
| all modules (default) | opencreat | cw_exec | 2 | 4948 | 18669 | 3980 |
| all modules (default) | opencreat | cw_exit | 2 | 1418 | 159 | 736 |
| all modules (default) | opencreat | cw_fork | 2 | 1776 | 186 | 880 |
| all modules (default) | opencreat | cw_sys_exit | 1000364 | 57 | 148880 | 22782 |
| all modules (default) | create | cw_exec | 2 | 3998 | 18669 | 3980 |
| all modules (default) | create | cw_exit | 2 | 963 | 159 | 736 |
| all modules (default) | create | cw_fork | 3 | 1256 | 186 | 880 |
| all modules (default) | create | cw_sys_exit | 300557 | 96 | 148880 | 22782 |
| all modules (default) | connect | cw_exec | 2 | 4379 | 18669 | 3980 |
| all modules (default) | connect | cw_exit | 2 | 748 | 159 | 736 |
| all modules (default) | connect | cw_fork | 3 | 1171 | 186 | 880 |
| all modules (default) | connect | cw_sys_exit | 101873 | 85 | 148880 | 22782 |
| all modules (default) | connect | cw_tcp_state | 200002 | 72 | 814 | 1879 |
| all modules (default) | fork | cw_exec | 2 | 3788 | 18669 | 3980 |
| all modules (default) | fork | cw_exit | 3002 | 535 | 159 | 736 |
| all modules (default) | fork | cw_fork | 3003 | 685 | 186 | 880 |
| all modules (default) | fork | cw_sys_exit | 12592 | 116 | 148880 | 22782 |
| all modules (default) | exec | cw_exec | 3002 | 3123 | 18669 | 3980 |
| all modules (default) | exec | cw_exit | 3002 | 834 | 159 | 736 |
| all modules (default) | exec | cw_fork | 3004 | 1225 | 186 | 880 |
| all modules (default) | exec | cw_sys_exit | 163556 | 67 | 148880 | 22782 |
| all modules, no rate limit | null | cw_exec | 2 | 4755 | 18669 | 3980 |
| all modules, no rate limit | null | cw_exit | 2 | 1738 | 159 | 736 |
| all modules, no rate limit | null | cw_fork | 2 | 1574 | 186 | 880 |
| all modules, no rate limit | null | cw_sys_exit | 3000449 | 32 | 148880 | 22782 |
| all modules, no rate limit | read | cw_exec | 2 | 4662 | 18669 | 3980 |
| all modules, no rate limit | read | cw_exit | 2 | 1836 | 159 | 736 |
| all modules, no rate limit | read | cw_fork | 2 | 1457 | 186 | 880 |
| all modules, no rate limit | read | cw_sys_exit | 2000371 | 30 | 148880 | 22782 |
| all modules, no rate limit | open | cw_exec | 2 | 4036 | 18669 | 3980 |
| all modules, no rate limit | open | cw_exit | 2 | 1967 | 159 | 736 |
| all modules, no rate limit | open | cw_fork | 2 | 1802 | 186 | 880 |
| all modules, no rate limit | open | cw_sys_exit | 1000439 | 34 | 148880 | 22782 |
| all modules, no rate limit | opencreat | cw_exec | 2 | 4544 | 18669 | 3980 |
| all modules, no rate limit | opencreat | cw_exit | 2 | 1630 | 159 | 736 |
| all modules, no rate limit | opencreat | cw_fork | 2 | 1480 | 186 | 880 |
| all modules, no rate limit | opencreat | cw_sys_exit | 1000491 | 56 | 148880 | 22782 |
| all modules, no rate limit | create | cw_exec | 2 | 4142 | 18669 | 3980 |
| all modules, no rate limit | create | cw_exit | 2 | 900 | 159 | 736 |
| all modules, no rate limit | create | cw_fork | 4 | 1230 | 186 | 880 |
| all modules, no rate limit | create | cw_sys_exit | 311734 | 333 | 148880 | 22782 |
| all modules, no rate limit | connect | cw_exec | 2 | 4104 | 18669 | 3980 |
| all modules, no rate limit | connect | cw_exit | 2 | 1184 | 159 | 736 |
| all modules, no rate limit | connect | cw_fork | 2 | 1730 | 186 | 880 |
| all modules, no rate limit | connect | cw_sys_exit | 102058 | 100 | 148880 | 22782 |
| all modules, no rate limit | connect | cw_tcp_state | 200002 | 505 | 814 | 1879 |
| all modules, no rate limit | fork | cw_exec | 2 | 3850 | 18669 | 3980 |
| all modules, no rate limit | fork | cw_exit | 3002 | 675 | 159 | 736 |
| all modules, no rate limit | fork | cw_fork | 3003 | 707 | 186 | 880 |
| all modules, no rate limit | fork | cw_sys_exit | 12607 | 138 | 148880 | 22782 |
| all modules, no rate limit | exec | cw_exec | 3002 | 2630 | 18669 | 3980 |
| all modules, no rate limit | exec | cw_exit | 3002 | 664 | 159 | 736 |
| all modules, no rate limit | exec | cw_fork | 3002 | 896 | 186 | 880 |
| all modules, no rate limit | exec | cw_sys_exit | 163229 | 60 | 148880 | 22782 |
| all modules, no rate limit, --verify-entry | null | cw_exec | 2 | 4792 | 18669 | 3980 |
| all modules, no rate limit, --verify-entry | null | cw_exit | 2 | 2095 | 159 | 736 |
| all modules, no rate limit, --verify-entry | null | cw_fork | 2 | 1829 | 186 | 880 |
| all modules, no rate limit, --verify-entry | null | cw_sys_enter | 3000449 | 29 | 83 | 201 |
| all modules, no rate limit, --verify-entry | null | cw_sys_exit | 3000449 | 29 | 148880 | 22782 |
| all modules, no rate limit, --verify-entry | read | cw_exec | 2 | 4497 | 18669 | 3980 |
| all modules, no rate limit, --verify-entry | read | cw_exit | 2 | 1989 | 159 | 736 |
| all modules, no rate limit, --verify-entry | read | cw_fork | 2 | 1964 | 186 | 880 |
| all modules, no rate limit, --verify-entry | read | cw_sys_enter | 2000456 | 33 | 83 | 201 |
| all modules, no rate limit, --verify-entry | read | cw_sys_exit | 2000456 | 31 | 148880 | 22782 |
| all modules, no rate limit, --verify-entry | open | cw_exec | 2 | 3900 | 18669 | 3980 |
| all modules, no rate limit, --verify-entry | open | cw_exit | 2 | 1802 | 159 | 736 |
| all modules, no rate limit, --verify-entry | open | cw_fork | 2 | 1860 | 186 | 880 |
| all modules, no rate limit, --verify-entry | open | cw_sys_enter | 1000557 | 31 | 83 | 201 |
| all modules, no rate limit, --verify-entry | open | cw_sys_exit | 1000557 | 32 | 148880 | 22782 |
| all modules, no rate limit, --verify-entry | opencreat | cw_exec | 2 | 4732 | 18669 | 3980 |
| all modules, no rate limit, --verify-entry | opencreat | cw_exit | 2 | 1731 | 159 | 736 |
| all modules, no rate limit, --verify-entry | opencreat | cw_fork | 2 | 1771 | 186 | 880 |
| all modules, no rate limit, --verify-entry | opencreat | cw_sys_enter | 1000372 | 31 | 83 | 201 |
| all modules, no rate limit, --verify-entry | opencreat | cw_sys_exit | 1000372 | 52 | 148880 | 22782 |
| all modules, no rate limit, --verify-entry | create | cw_exec | 2 | 4819 | 18669 | 3980 |
| all modules, no rate limit, --verify-entry | create | cw_exit | 2 | 863 | 159 | 736 |
| all modules, no rate limit, --verify-entry | create | cw_fork | 3 | 915 | 186 | 880 |
| all modules, no rate limit, --verify-entry | create | cw_sys_enter | 309961 | 42 | 83 | 201 |
| all modules, no rate limit, --verify-entry | create | cw_sys_exit | 309962 | 368 | 148880 | 22782 |
| all modules, no rate limit, --verify-entry | create | cw_tcp_state | 4 | 3154 | 814 | 1879 |
| all modules, no rate limit, --verify-entry | connect | cw_exec | 2 | 4637 | 18669 | 3980 |
| all modules, no rate limit, --verify-entry | connect | cw_exit | 2 | 1208 | 159 | 736 |
| all modules, no rate limit, --verify-entry | connect | cw_fork | 3 | 1530 | 186 | 880 |
| all modules, no rate limit, --verify-entry | connect | cw_sys_enter | 101885 | 35 | 83 | 201 |
| all modules, no rate limit, --verify-entry | connect | cw_sys_exit | 101885 | 104 | 148880 | 22782 |
| all modules, no rate limit, --verify-entry | connect | cw_tcp_state | 200002 | 91 | 814 | 1879 |
| all modules, no rate limit, --verify-entry | fork | cw_exec | 2 | 4110 | 18669 | 3980 |
| all modules, no rate limit, --verify-entry | fork | cw_exit | 3002 | 558 | 159 | 736 |
| all modules, no rate limit, --verify-entry | fork | cw_fork | 3002 | 576 | 186 | 880 |
| all modules, no rate limit, --verify-entry | fork | cw_sys_enter | 12532 | 102 | 83 | 201 |
| all modules, no rate limit, --verify-entry | fork | cw_sys_exit | 12532 | 100 | 148880 | 22782 |
| all modules, no rate limit, --verify-entry | exec | cw_exec | 3002 | 2852 | 18669 | 3980 |
| all modules, no rate limit, --verify-entry | exec | cw_exit | 3002 | 710 | 159 | 736 |
| all modules, no rate limit, --verify-entry | exec | cw_fork | 3003 | 1147 | 186 | 880 |
| all modules, no rate limit, --verify-entry | exec | cw_sys_enter | 164146 | 49 | 83 | 201 |
| all modules, no rate limit, --verify-entry | exec | cw_sys_exit | 164146 | 63 | 148880 | 22782 |
| all modules, wake per record | null | cw_exec | 2 | 26008 | 18669 | 3980 |
| all modules, wake per record | null | cw_exit | 2 | 17221 | 159 | 736 |
| all modules, wake per record | null | cw_fork | 2 | 25206 | 186 | 880 |
| all modules, wake per record | null | cw_sys_exit | 3000437 | 34 | 148880 | 22782 |
| all modules, wake per record | read | cw_exec | 2 | 16855 | 18669 | 3980 |
| all modules, wake per record | read | cw_exit | 2 | 16518 | 159 | 736 |
| all modules, wake per record | read | cw_fork | 2 | 12307 | 186 | 880 |
| all modules, wake per record | read | cw_sys_exit | 2000436 | 32 | 148880 | 22782 |
| all modules, wake per record | open | cw_exec | 2 | 23582 | 18669 | 3980 |
| all modules, wake per record | open | cw_exit | 2 | 17176 | 159 | 736 |
| all modules, wake per record | open | cw_fork | 2 | 13136 | 186 | 880 |
| all modules, wake per record | open | cw_sys_exit | 1000421 | 37 | 148880 | 22782 |
| all modules, wake per record | opencreat | cw_exec | 2 | 20023 | 18669 | 3980 |
| all modules, wake per record | opencreat | cw_exit | 2 | 20460 | 159 | 736 |
| all modules, wake per record | opencreat | cw_fork | 2 | 26657 | 186 | 880 |
| all modules, wake per record | opencreat | cw_sys_exit | 1000426 | 54 | 148880 | 22782 |
| all modules, wake per record | create | cw_exec | 2 | 30880 | 18669 | 3980 |
| all modules, wake per record | create | cw_exit | 2 | 17564 | 159 | 736 |
| all modules, wake per record | create | cw_fork | 2 | 14313 | 186 | 880 |
| all modules, wake per record | create | cw_sys_exit | 747965 | 785 | 148880 | 22782 |
| all modules, wake per record | connect | cw_exec | 2 | 23962 | 18669 | 3980 |
| all modules, wake per record | connect | cw_exit | 2 | 9334 | 159 | 736 |
| all modules, wake per record | connect | cw_fork | 2 | 15926 | 186 | 880 |
| all modules, wake per record | connect | cw_sys_exit | 326407 | 311 | 148880 | 22782 |
| all modules, wake per record | connect | cw_tcp_state | 200002 | 840 | 814 | 1879 |
| all modules, wake per record | fork | cw_exec | 2 | 17634 | 18669 | 3980 |
| all modules, wake per record | fork | cw_exit | 3002 | 10957 | 159 | 736 |
| all modules, wake per record | fork | cw_fork | 3002 | 12639 | 186 | 880 |
| all modules, wake per record | fork | cw_sys_exit | 74225 | 74 | 148880 | 22782 |
| all modules, wake per record | exec | cw_exec | 3002 | 25389 | 18669 | 3980 |
| all modules, wake per record | exec | cw_exit | 3003 | 19749 | 159 | 736 |
| all modules, wake per record | exec | cw_fork | 3003 | 18872 | 186 | 880 |
| all modules, wake per record | exec | cw_sys_exit | 252766 | 71 | 148880 | 22782 |
