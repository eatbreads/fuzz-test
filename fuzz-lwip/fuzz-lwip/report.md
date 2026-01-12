《软件测试实验》模糊测试实践报告（进行中）

项目是 third_party_lwip，这次把入口放在 ethernet_input（third_party_lwip/src/netif/ethernet.c）。它接收原始以太网帧，解析头部后按 EtherType 分发到 IPv4、ARP、IPv6 等路径。输入正好来自外部网络帧，长度不足、头部字段异常、未知类型、VLAN 等边界情况都容易触发分支，因此很适合作为模糊测试目标。相关依赖主要是 netif、pbuf 内存池以及 ARP/IPv4/IPv6 解析逻辑，在 NO_SYS 配置下可以稳定单机运行。

驱动思路很直接，尽量让数据更快进入被测函数。单次初始化 lwIP 栈与测试 netif，随后将输入裁剪到合理上限、分配 PBUF_RAW，把字节复制进 pbuf 链后调用 ethernet_input。返回值若提示失败就释放 pbuf，再用 sys_check_timeouts 触发超时路径，覆盖更多代码。流程图已经整理成 PlantUML，顺序图在 docs/ethernet_fuzz_sequence.puml，活动图在 docs/ethernet_fuzz_activity.puml。

实现上使用 LibFuzzer（clang -fsanitize=fuzzer），驱动代码在 fuzz/lwip_ethernet_fuzzer.cpp。lwIP 的配置在 fuzz/lwipopts.h，关闭校验并开启 IPv6/IGMP/DHCP/DNS 等模块，尽量拓宽分支。初始语料放在 fuzz/corpus/seed_ipv4.bin 和 fuzz/corpus/seed_arp.bin，用于引导解析进入 IPv4 和 ARP 路径。

构建脚本是 ./config_fuzzing.sh，运行可以直接执行 ./fuzz/lwip_ethernet_fuzzer fuzz/corpus -artifact_prefix=fuzz/crashes/ -max_total_time=60。覆盖率报告通过 ./report_coverage.sh 生成，HTML 输出位于 reports/cov_html/index.html。

目前驱动与语料已完成并能正常跑通。覆盖率报告已生成，接下来准备补充截图与运行日志片段，方便复现与评分。

后续准备在语料里加入 IPv6、ICMP、UDP/TCP 的典型包，必要时拆成多包输入，模拟链路层连续帧；另外会尝试启用更多协议或应用层模块，提高覆盖并观察是否引入新的异常路径。

近期新增了一批面向不同协议路径的语料，用同一个 ethernet_input 驱动入口触发更多协议栈处理函数。新增文件包括 IPv4/IPv6 的 UDP、TCP、ICMP、IGMP、ICMPv6 等最小报文样本，位置在 fuzz/corpus/seed_ipv4_udp.bin、fuzz/corpus/seed_ipv4_tcp.bin、fuzz/corpus/seed_ipv4_icmp.bin、fuzz/corpus/seed_ipv4_igmp.bin、fuzz/corpus/seed_ipv6_icmp6.bin、fuzz/corpus/seed_ipv6_udp.bin、fuzz/corpus/seed_ipv6_tcp.bin。这样做的目的很直接，就是让 ethernet_input 在解析后可以进入 ip4_input、ip6_input、udp_input、tcp_input、icmp_input、igmp_input、icmp6_input 等路径，尽量覆盖清单里提到的目标函数。

覆盖率已重新生成，HTML 报告位于 reports/cov_html/index.html，之后会补上关键页面截图和运行日志片段。

最近补充了 driver 的输入路径，让同一份 fuzzer 可以用不同模式直接触发 ARP、IPv4、IPv6 的入口函数。具体做法是用输入首字节作为模式选择：0 走 ethernet_input，1 走 etharp_input，2 走 ip4_input，3 走 ip6_input，并在这些分支里构造最小可解析的报文头部。这样可以更稳定地进入 udp_input、tcp_input、icmp_input、igmp_input、icmp6_input 等后续处理路径，覆盖更完整的协议栈逻辑。

为了覆盖 ip4_addr.c 里的辅助函数，又加了一条更轻量的执行路径：当输入首字节的高位被置位时，会额外调用 ip4addr_ntoa_r、ip4addr_aton 和 ip4_addr_netmask_valid。思路是把原始输入的一部分转换成可控的字符串（并确保 NUL 结尾），这样 ip4addr_aton 可以吃到不同格式的地址文本；同时用字节拼出一个 32 位 netmask，交给 ip4_addr_netmask_valid 做合法性判断。ip4addr_ntoa_r 则使用固定的 IPv4 地址生成字符串，主要用于覆盖输出路径与缓冲区长度分支。这一块不依赖网络栈状态，执行成本低，适合作为“顺手带上”的覆盖补充。

对应的覆盖率再次生成，运行时长按脚本设置的 -max_total_time=30 执行。覆盖率报告输出到 reports/cov_html/index.html，里面可以看到 ip4_addr.c 的相关函数已进入统计范围，之后我会从报告里截取关键页面放进最终文档。

针对 icmp.c 的两个目标函数，又补了一条更确定的触发路径。icmp_input 需要 ip4_input 设定当前包上下文，并依赖 ICMP Echo Request 才会走到 icmp_send_response，所以这次在 driver 里增加了一个“固定 ICMP 回显请求”的构造分支。它会生成一个最小 IPv4 头和 8 字节 ICMP Echo 请求头，类型固定为 8、code 为 0，源/目的地址从输入里摘取部分字节填充。这样做的好处是尽量减少随机负载导致的提前丢包，稳定进入 icmp_input 的核心逻辑，同时让 icmp_send_response 的分配与发送路径也能被覆盖。由于 lwipopts 中关闭了 IP/ICMP 校验，这条路径不需要计算校验和，也能保持稳定触发。

在 tcp_in.c 的覆盖上，我增加了一条更明确的 TCP 入口路径。思路是构造一个最小的 IPv4+TCP SYN 包，让 ip4_input 负责建立上下文，然后由 tcp_input 接管解析。SYN 报文更容易触发状态机初始化分支，比完全随机的 TCP 负载更稳定。具体实现是添加一个分支，生成 20 字节 IPv4 头和 20 字节 TCP 头，设置 data offset=5、flags=SYN，端口和序号从输入中取部分字节，剩余字段用固定值填充。这样既能进入 tcp_input 的关键解析逻辑，也能减少因为字段不完整而被早期丢弃的情况。

但 tcp.c 的覆盖依然偏低，主要原因是缺乏可用的监听上下文和更完整的 TCP 报文组合。为此我在 driver 初始化时创建一个固定端口的监听 pcb，并设置 accept/recv 回调，确保 SYN 能触发新的连接处理。与此同时新增一个 TCP 报文分支，构造最小 IPv4+TCP 段并强制携带 SYN 标志，同时允许输入控制源端口、序号、窗口和少量 payload。这样可以让 tcp_input 走到更多与连接建立、状态转换、接收路径相关的逻辑，同时也会触达 tcp.c 中对 PCB 管理、监听状态和接收处理的代码。这个分支不会依赖外部网络环境，成本不高，但能显著提升 tcp_in.c 与 tcp.c 的可达路径数。

为了把 tcp.c 里连接关闭和窗口更新相关的函数跑起来，我又补了一个“控制操作”分支。这个分支会在已经建立连接（accept 之后）时，对最近一次的 pcb 依次触发 tcp_update_rcv_ann_wnd、tcp_close、tcp_shutdown 或 tcp_abandon 等路径。这样能覆盖 tcp_close_shutdown、tcp_close_shutdown_fin 以及相关的状态流转逻辑，同时也能触发 tcp_update_rcv_ann_wnd 的窗口更新分支。额外还加入了对监听 pcb 的关闭操作，确保 tcp_listen_closed 相关逻辑也能被执行。为避免监听被关闭后无法继续接收连接，driver 会在需要时重新创建监听 pcb。

最后针对 icmp6_input，我补了一个固定的 ICMPv6 Echo Request 构造分支。它会生成最小 IPv6 头（payload length=8、next header=58）和 8 字节 ICMPv6 Echo 请求，并把地址字段从输入数据里抽取填充。这样就能稳定进入 icmp6_input 的主路径，不再依赖随机的 IPv6 负载格式。覆盖率也已重新生成，报告输出在 reports/cov_html/index.html。

根据最新需求，icmp6_input 现在改为直接调用而不是通过 ip6_input 间接触发。实现方式是在 driver 里构造最小的 8 字节 ICMPv6 Echo Request，然后直接调用 icmp6_input，同时手动填充 ip6_current_src_addr 和 ip6_current_dest_addr，确保函数内部对地址的访问不落空。这样可以把测试路径更集中地对准 icmp6_input 本身，避免 ip6_input 的前置校验把包提前丢掉。覆盖率已重新生成，仍然输出在 reports/cov_html/index.html。

tcp_out.c 之前完全没覆盖到，我补了一个“主动发送”分支，使用已有的连接 pcb 调用 tcp_write 和 tcp_output，把 payload 写入发送队列并触发输出。这样可以进入 tcp_out.c 的发送路径，比如分段、窗口更新、发送队列处理等逻辑。这个分支只在 tcp_last_pcb 已建立后执行，避免无效调用，同时写入长度做了上限控制，防止一次写入过大导致失败。覆盖率已重新生成，报告仍在 reports/cov_html/index.html。

但实际跑完后 tcp_out.c 仍然没有命中，于是又补了一个更直接的触发方式：创建一个新的 pcb，调用 tcp_connect 让栈主动发送 SYN，然后根据输入写入一段小 payload 并再次调用 tcp_output。这样会走到 tcp_out.c 里与 SYN/发送队列/输出相关的路径，避免依赖已经建立的连接状态。为了防止 pcb 泄漏，执行后用 tcp_abandon 立即释放。覆盖率报告已重新生成，路径仍为 reports/cov_html/index.html。

针对 dhcp.c 覆盖率偏低的问题，我新增了一个 DHCP 触发分支：先调用 dhcp_start 让客户端进入初始化/发现流程，然后根据输入位选择性执行 dhcp_inform，接着调用 dhcp_network_changed_link_up 来模拟链路变化导致的重新协商，最后用 dhcp_release_and_stop 收尾释放资源。这样可以进入 dhcp_create_msg、option 组装、状态切换、PCB 复用等路径。由于 netif 已经是 up 且 MTU 足够，流程不依赖外部网络环境，但能稳定覆盖 dhcp.c 中多数核心逻辑。覆盖率已重新生成，报告仍在 reports/cov_html/index.html。

dns.c 的覆盖也补了一条专门的触发路径：在 driver 中设置 DNS 服务器地址，构造一个可控的 hostname（从输入中截取并保证 NUL 结尾），然后分别调用 dns_gethostbyname 与 dns_gethostbyname_addrtype，并执行一次 dns_tmr。这个组合能覆盖初始化、查询参数校验、地址类型分支以及超时逻辑等路径，而且不需要真正联网。覆盖率已重新生成，报告仍在 reports/cov_html/index.html。

ip6_frag.c 的覆盖通过新增一个“最小分片重组”分支来提升。driver 会构造一个包含 IPv6 头与 Fragment Header 的最小片段，把 ip6_current_header 和 src/dest 地址手动设置好，再调用 ip6_reass 触发重组逻辑。这样可以覆盖重组队列管理、片段头解析和基础合法性检查，不需要完整的多片段流量也能进入关键路径。覆盖率已重新生成，报告仍在 reports/cov_html/index.html。
