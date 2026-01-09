《软件测试实验》模糊测试实践报告（进行中）

项目是 third_party_lwip，这次把入口放在 ethernet_input（third_party_lwip/src/netif/ethernet.c）。它接收原始以太网帧，解析头部后按 EtherType 分发到 IPv4、ARP、IPv6 等路径。输入正好来自外部网络帧，长度不足、头部字段异常、未知类型、VLAN 等边界情况都容易触发分支，因此很适合作为模糊测试目标。相关依赖主要是 netif、pbuf 内存池以及 ARP/IPv4/IPv6 解析逻辑，在 NO_SYS 配置下可以稳定单机运行。

驱动思路很直接，尽量让数据更快进入被测函数。单次初始化 lwIP 栈与测试 netif，随后将输入裁剪到合理上限、分配 PBUF_RAW，把字节复制进 pbuf 链后调用 ethernet_input。返回值若提示失败就释放 pbuf，再用 sys_check_timeouts 触发超时路径，覆盖更多代码。流程图已经整理成 PlantUML，顺序图在 docs/ethernet_fuzz_sequence.puml，活动图在 docs/ethernet_fuzz_activity.puml。

实现上使用 LibFuzzer（clang -fsanitize=fuzzer），驱动代码在 fuzz/lwip_ethernet_fuzzer.cpp。lwIP 的配置在 fuzz/lwipopts.h，关闭校验并开启 IPv6/IGMP/DHCP/DNS 等模块，尽量拓宽分支。初始语料放在 fuzz/corpus/seed_ipv4.bin 和 fuzz/corpus/seed_arp.bin，用于引导解析进入 IPv4 和 ARP 路径。

构建脚本是 ./config_fuzzing.sh，运行可以直接执行 ./fuzz/lwip_ethernet_fuzzer fuzz/corpus -artifact_prefix=fuzz/crashes/ -max_total_time=60。覆盖率报告通过 ./report_coverage.sh 生成，HTML 输出位于 reports/cov_html/index.html。

目前驱动与语料已完成并能正常跑通。覆盖率报告已生成，接下来准备补充截图与运行日志片段，方便复现与评分。

后续准备在语料里加入 IPv6、ICMP、UDP/TCP 的典型包，必要时拆成多包输入，模拟链路层连续帧；另外会尝试启用更多协议或应用层模块，提高覆盖并观察是否引入新的异常路径。

近期新增了一批面向不同协议路径的语料，用同一个 ethernet_input 驱动入口触发更多协议栈处理函数。新增文件包括 IPv4/IPv6 的 UDP、TCP、ICMP、IGMP、ICMPv6 等最小报文样本，位置在 fuzz/corpus/seed_ipv4_udp.bin、fuzz/corpus/seed_ipv4_tcp.bin、fuzz/corpus/seed_ipv4_icmp.bin、fuzz/corpus/seed_ipv4_igmp.bin、fuzz/corpus/seed_ipv6_icmp6.bin、fuzz/corpus/seed_ipv6_udp.bin、fuzz/corpus/seed_ipv6_tcp.bin。这样做的目的很直接，就是让 ethernet_input 在解析后可以进入 ip4_input、ip6_input、udp_input、tcp_input、icmp_input、igmp_input、icmp6_input 等路径，尽量覆盖清单里提到的目标函数。

覆盖率已重新生成，HTML 报告位于 reports/cov_html/index.html，之后会补上关键页面截图和运行日志片段。

