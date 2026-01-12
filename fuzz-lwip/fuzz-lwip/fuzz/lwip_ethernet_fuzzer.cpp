#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cstdlib>

#include "lwip/init.h"
#include "lwip/ip4.h"
#include "lwip/ip4_addr.h"
#include "lwip/ip6.h"
#include "lwip/ip6_addr.h"
#include "lwip/icmp6.h"
#include "lwip/ip_addr.h"
#include "lwip/dhcp.h"
#include "lwip/dns.h"
#include "lwip/ip6_frag.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/prot/ip.h"
#include "lwip/prot/ip4.h"
#include "lwip/prot/ip6.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include "netif/etharp.h"

#if LWIP_IPV6
#include "lwip/ethip6.h"
#include "lwip/nd6.h"
#endif

#if defined(LWIP_FUZZ_SYS_NOW)
extern "C" u32_t sys_now_offset = 0;
#endif

#if defined(LWIP_RAND_FOR_FUZZ)
extern "C" u32_t lwip_fuzz_rand(void)
{
  static u32_t state = 0xdeadbeef;
  state = state * 1103515245u + 12345u;
  return state;
}
#endif

static struct netif net_test;
static int netif_inited = 0;
static const size_t kMaxFrame = 2048;
static struct tcp_pcb *tcp_listen_pcb = nullptr;
static struct tcp_pcb *tcp_last_pcb = nullptr;
static const u16_t kTcpListenPort = 1234;

static err_t lwip_tx_func(struct netif *netif, struct pbuf *p)
{
  LWIP_UNUSED_ARG(netif);
  LWIP_UNUSED_ARG(p);
  return ERR_OK;
}

static err_t testif_init(struct netif *netif)
{
  netif->name[0] = 'f';
  netif->name[1] = 'z';
  netif->output = etharp_output;
  netif->linkoutput = lwip_tx_func;
  netif->mtu = 1500;
  netif->hwaddr_len = 6;
  netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_IGMP;

  netif->hwaddr[0] = 0x00;
  netif->hwaddr[1] = 0x23;
  netif->hwaddr[2] = 0xC1;
  netif->hwaddr[3] = 0xDE;
  netif->hwaddr[4] = 0xD0;
  netif->hwaddr[5] = 0x0D;

#if LWIP_IPV6
  netif->output_ip6 = ethip6_output;
  netif_create_ip6_linklocal_address(netif, 1);
  netif->flags |= NETIF_FLAG_MLD6;
#endif

  return ERR_OK;
}

static void init_lwip_once(void)
{
  if (netif_inited) {
    return;
  }

  lwip_init();

  ip4_addr_t addr;
  ip4_addr_t netmask;
  ip4_addr_t gw;
  IP4_ADDR(&addr, 172, 30, 115, 84);
  IP4_ADDR(&netmask, 255, 255, 255, 0);
  IP4_ADDR(&gw, 172, 30, 115, 1);

  netif_add(&net_test, &addr, &netmask, &gw, &net_test, testif_init, ethernet_input);
  netif_set_up(&net_test);
  netif_set_link_up(&net_test);

#if LWIP_IPV6
  nd6_tmr();
#endif

  if (tcp_listen_pcb == nullptr) {
    tcp_listen_pcb = tcp_new();
    if (tcp_listen_pcb != nullptr) {
      if (tcp_bind(tcp_listen_pcb, IP_ANY_TYPE, kTcpListenPort) == ERR_OK) {
        tcp_listen_pcb = tcp_listen(tcp_listen_pcb);
      }
    }
  }

  netif_inited = 1;
}

static struct pbuf *pbuf_from_bytes(const uint8_t *data, size_t len)
{
  if (data == nullptr || len == 0 || len > 0xFFFF) {
    return nullptr;
  }
  struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_POOL);
  if (p == nullptr) {
    return nullptr;
  }
  const uint8_t *cursor = data;
  for (struct pbuf *q = p; q != nullptr; q = q->next) {
    memcpy(q->payload, cursor, q->len);
    cursor += q->len;
  }
  return p;
}

static void call_ethernet_input(const uint8_t *data, size_t size)
{
  const size_t use_len = size > kMaxFrame ? kMaxFrame : size;
  struct pbuf *p = pbuf_from_bytes(data, use_len);
  if (p == nullptr) {
    return;
  }
  err_t err = ethernet_input(p, &net_test);
  if (err != ERR_OK) {
    pbuf_free(p);
  }
}

static void build_ipv4_packet(const uint8_t *data, size_t size,
                              uint8_t proto, uint8_t *out, size_t *out_len)
{
  const size_t min_payload = (proto == IP_PROTO_TCP) ? 20 :
                             (proto == IP_PROTO_UDP) ? 8 :
                             8;
  const size_t max_payload = 512;
  size_t payload_len = size > max_payload ? max_payload : size;
  if (payload_len < min_payload) {
    payload_len = min_payload;
  }
  const size_t total_len = 20 + payload_len;

  out[0] = 0x45; /* version + IHL */
  out[1] = 0x00;
  out[2] = (uint8_t)((total_len >> 8) & 0xff);
  out[3] = (uint8_t)(total_len & 0xff);
  out[4] = 0x00;
  out[5] = 0x00;
  out[6] = 0x00;
  out[7] = 0x00;
  out[8] = 0x40;
  out[9] = proto;
  out[10] = 0x00;
  out[11] = 0x00;
  out[12] = (size > 0) ? data[0] : 10;
  out[13] = (size > 1) ? data[1] : 0;
  out[14] = (size > 2) ? data[2] : 0;
  out[15] = (size > 3) ? data[3] : 1;
  out[16] = (size > 4) ? data[4] : 10;
  out[17] = (size > 5) ? data[5] : 0;
  out[18] = (size > 6) ? data[6] : 0;
  out[19] = (size > 7) ? data[7] : 2;

  size_t copy_len = size;
  if (copy_len > payload_len) {
    copy_len = payload_len;
  }
  if (copy_len > 0) {
    memcpy(out + 20, data, copy_len);
  }
  if (payload_len > copy_len) {
    memset(out + 20 + copy_len, 0, payload_len - copy_len);
  }

  *out_len = total_len;
}

static void call_ip4_input(const uint8_t *data, size_t size)
{
  uint8_t packet[20 + 512];
  uint8_t proto = IP_PROTO_ICMP;
  if (size > 0) {
    switch (data[0] & 0x03) {
      case 0: proto = IP_PROTO_UDP; break;
      case 1: proto = IP_PROTO_TCP; break;
      case 2: proto = IP_PROTO_IGMP; break;
      default: proto = IP_PROTO_ICMP; break;
    }
  }
  size_t packet_len = 0;
  build_ipv4_packet(data + (size > 0 ? 1 : 0), size > 0 ? size - 1 : 0,
                    proto, packet, &packet_len);

  struct pbuf *p = pbuf_from_bytes(packet, packet_len);
  if (p == nullptr) {
    return;
  }
  err_t err = ip4_input(p, &net_test);
  if (err != ERR_OK) {
    pbuf_free(p);
  }
}

static void call_ip4_icmp_echo(const uint8_t *data, size_t size)
{
  uint8_t packet[20 + 8];
  const size_t total_len = sizeof(packet);
  packet[0] = 0x45;
  packet[1] = 0x00;
  packet[2] = 0x00;
  packet[3] = (uint8_t)total_len;
  packet[4] = 0x00;
  packet[5] = 0x00;
  packet[6] = 0x00;
  packet[7] = 0x00;
  packet[8] = 0x40;
  packet[9] = IP_PROTO_ICMP;
  packet[10] = 0x00;
  packet[11] = 0x00;
  packet[12] = (size > 0) ? data[0] : 10;
  packet[13] = (size > 1) ? data[1] : 0;
  packet[14] = (size > 2) ? data[2] : 0;
  packet[15] = (size > 3) ? data[3] : 1;
  packet[16] = (size > 4) ? data[4] : 10;
  packet[17] = (size > 5) ? data[5] : 0;
  packet[18] = (size > 6) ? data[6] : 0;
  packet[19] = (size > 7) ? data[7] : 2;

  packet[20] = 8;  /* ICMP Echo Request */
  packet[21] = 0;  /* code */
  packet[22] = 0;  /* checksum (unused in fuzz config) */
  packet[23] = 0;
  packet[24] = (size > 8) ? data[8] : 0;
  packet[25] = (size > 9) ? data[9] : 1;
  packet[26] = (size > 10) ? data[10] : 0;
  packet[27] = (size > 11) ? data[11] : 1;

  struct pbuf *p = pbuf_from_bytes(packet, sizeof(packet));
  if (p == nullptr) {
    return;
  }
  err_t err = ip4_input(p, &net_test);
  if (err != ERR_OK) {
    pbuf_free(p);
  }
}

static void call_ip6_icmp_echo(const uint8_t *data, size_t size)
{
  uint8_t icmp_payload[8];
  icmp_payload[0] = 128; /* ICMPv6 Echo Request */
  icmp_payload[1] = 0;
  icmp_payload[2] = 0;
  icmp_payload[3] = 0;
  icmp_payload[4] = (size > 0) ? data[0] : 0;
  icmp_payload[5] = (size > 1) ? data[1] : 1;
  icmp_payload[6] = (size > 2) ? data[2] : 0;
  icmp_payload[7] = (size > 3) ? data[3] : 1;

  ip6_addr_t src;
  ip6_addr_t dst;
  memset(&src, 0, sizeof(src));
  memset(&dst, 0, sizeof(dst));
  for (int i = 0; i < 16; ++i) {
    ((uint8_t *)&src.addr)[i] = (size > (size_t)(i + 4)) ? data[i + 4] : 0x20;
    ((uint8_t *)&dst.addr)[i] = (size > (size_t)(i + 20)) ? data[i + 20] : 0x30;
  }
  ip6_addr_set(ip6_current_src_addr(), &src);
  ip6_addr_set(ip6_current_dest_addr(), &dst);

  struct pbuf *p = pbuf_from_bytes(icmp_payload, sizeof(icmp_payload));
  if (p == nullptr) {
    return;
  }
  icmp6_input(p, &net_test);
  return;
}

static void call_ip4_tcp_syn(const uint8_t *data, size_t size)
{
  uint8_t packet[20 + 20];
  const size_t total_len = sizeof(packet);
  packet[0] = 0x45;
  packet[1] = 0x00;
  packet[2] = 0x00;
  packet[3] = (uint8_t)total_len;
  packet[4] = 0x00;
  packet[5] = 0x00;
  packet[6] = 0x00;
  packet[7] = 0x00;
  packet[8] = 0x40;
  packet[9] = IP_PROTO_TCP;
  packet[10] = 0x00;
  packet[11] = 0x00;
  packet[12] = (size > 0) ? data[0] : 10;
  packet[13] = (size > 1) ? data[1] : 0;
  packet[14] = (size > 2) ? data[2] : 0;
  packet[15] = (size > 3) ? data[3] : 1;
  packet[16] = (size > 4) ? data[4] : 10;
  packet[17] = (size > 5) ? data[5] : 0;
  packet[18] = (size > 6) ? data[6] : 0;
  packet[19] = (size > 7) ? data[7] : 2;

  packet[20] = (size > 8) ? data[8] : 0x00;
  packet[21] = (size > 9) ? data[9] : 0x50;
  packet[22] = (size > 10) ? data[10] : 0x01;
  packet[23] = (size > 11) ? data[11] : 0xbb;
  packet[24] = (size > 12) ? data[12] : 0x00;
  packet[25] = (size > 13) ? data[13] : 0x00;
  packet[26] = (size > 14) ? data[14] : 0x00;
  packet[27] = (size > 15) ? data[15] : 0x01;
  packet[28] = 0x00;
  packet[29] = 0x00;
  packet[30] = 0x00;
  packet[31] = 0x00;
  packet[32] = 0x50;
  packet[33] = 0x02;
  packet[34] = 0x72;
  packet[35] = 0x10;
  packet[36] = 0x00;
  packet[37] = 0x00;
  packet[38] = 0x00;
  packet[39] = 0x00;

  struct pbuf *p = pbuf_from_bytes(packet, sizeof(packet));
  if (p == nullptr) {
    return;
  }
  err_t err = ip4_input(p, &net_test);
  if (err != ERR_OK) {
    pbuf_free(p);
  }
}

static err_t tcp_fuzz_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
  LWIP_UNUSED_ARG(arg);
  LWIP_UNUSED_ARG(err);
  if (p == nullptr) {
    tcp_close(pcb);
    return ERR_OK;
  }
  tcp_recved(pcb, p->tot_len);
  pbuf_free(p);
  return ERR_OK;
}

static err_t tcp_fuzz_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
  LWIP_UNUSED_ARG(arg);
  LWIP_UNUSED_ARG(err);
  if (pcb == nullptr) {
    return ERR_VAL;
  }
  tcp_last_pcb = pcb;
  tcp_recv(pcb, tcp_fuzz_recv);
  return ERR_OK;
}

static void ensure_tcp_listener(void)
{
  if (tcp_listen_pcb == nullptr) {
    tcp_listen_pcb = tcp_new();
    if (tcp_listen_pcb != nullptr) {
      if (tcp_bind(tcp_listen_pcb, IP_ANY_TYPE, kTcpListenPort) == ERR_OK) {
        tcp_listen_pcb = tcp_listen(tcp_listen_pcb);
      }
    }
  }
  if (tcp_listen_pcb != nullptr) {
    tcp_accept(tcp_listen_pcb, tcp_fuzz_accept);
  }
}

static void call_tcp_controls(const uint8_t *data, size_t size)
{
  if (tcp_last_pcb != nullptr) {
    (void)tcp_update_rcv_ann_wnd(tcp_last_pcb);
    const uint8_t op = (size > 0) ? (data[0] & 0x03) : 0;
    switch (op) {
      case 0:
        (void)tcp_close(tcp_last_pcb);
        break;
      case 1:
        (void)tcp_shutdown(tcp_last_pcb, 1, 0);
        break;
      case 2:
        (void)tcp_shutdown(tcp_last_pcb, 0, 1);
        break;
      default:
        tcp_abandon(tcp_last_pcb, 1);
        break;
    }
    tcp_last_pcb = nullptr;
  }

  if ((tcp_listen_pcb != nullptr) && (size > 1) && ((data[1] & 0x01) != 0)) {
    (void)tcp_close(tcp_listen_pcb);
    tcp_listen_pcb = nullptr;
  }
}

static void call_tcp_send_data(const uint8_t *data, size_t size)
{
  if (tcp_last_pcb == nullptr) {
    return;
  }
  size_t write_len = size;
  if (write_len > 256) {
    write_len = 256;
  }
  if (write_len == 0) {
    return;
  }
  if (tcp_write(tcp_last_pcb, data, (u16_t)write_len, TCP_WRITE_FLAG_COPY) == ERR_OK) {
    (void)tcp_output(tcp_last_pcb);
  }
}

static void call_tcp_connect_output(const uint8_t *data, size_t size)
{
  struct tcp_pcb *pcb = tcp_new();
  if (pcb == nullptr) {
    return;
  }
  ip_addr_t remote;
  u8_t last = (size > 0) ? data[0] : 37;
  IP_ADDR4(&remote, 172, 30, 115, last);

  if (tcp_connect(pcb, &remote, 80, nullptr) == ERR_OK) {
    size_t write_len = size > 1 ? (size - 1) : 0;
    if (write_len > 128) {
      write_len = 128;
    }
    if (write_len > 0) {
      (void)tcp_write(pcb, data + 1, (u16_t)write_len, TCP_WRITE_FLAG_COPY);
      (void)tcp_output(pcb);
    }
  }
  tcp_abandon(pcb, 1);
}

static void call_dhcp_cycle(const uint8_t *data, size_t size)
{
  (void)dhcp_start(&net_test);
  if (size > 0 && (data[0] & 0x01)) {
    dhcp_inform(&net_test);
  }
  dhcp_network_changed_link_up(&net_test);
  dhcp_release_and_stop(&net_test);
}

static void dns_found_cb(const char *name, const ip_addr_t *ipaddr, void *callback_arg)
{
  LWIP_UNUSED_ARG(name);
  LWIP_UNUSED_ARG(ipaddr);
  LWIP_UNUSED_ARG(callback_arg);
}

static void call_dns_cycle(const uint8_t *data, size_t size)
{
  ip_addr_t server;
  IP_ADDR4(&server, 8, 8, 8, 8);
  dns_setserver(0, &server);
  (void)dns_getserver(0);

  char name[64];
  size_t copy_len = size < (sizeof(name) - 1) ? size : (sizeof(name) - 1);
  if (copy_len == 0) {
    name[0] = 'a';
    name[1] = '\0';
  } else {
    memcpy(name, data, copy_len);
    name[copy_len] = '\0';
  }

  ip_addr_t addr;
  ip_addr_set_zero(&addr);
  u8_t atype = LWIP_DNS_ADDRTYPE_DEFAULT;
  if (size > 0) {
    switch (data[0] & 0x03) {
      case 0: atype = LWIP_DNS_ADDRTYPE_IPV4; break;
      case 1: atype = LWIP_DNS_ADDRTYPE_IPV6; break;
      case 2: atype = LWIP_DNS_ADDRTYPE_IPV4_IPV6; break;
      default: atype = LWIP_DNS_ADDRTYPE_IPV6_IPV4; break;
    }
  }

  (void)dns_gethostbyname(name, &addr, dns_found_cb, nullptr);
  (void)dns_gethostbyname_addrtype(name, &addr, dns_found_cb, nullptr, atype);
  dns_tmr();
}

static void call_ip6_fragment_reass(const uint8_t *data, size_t size)
{
  const size_t frag_payload_len = 8;
  const size_t total_len = IP6_HLEN + IP6_FRAG_HLEN + frag_payload_len;

  struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)total_len, PBUF_RAM);
  if (p == nullptr) {
    return;
  }
  struct ip6_hdr *ip6h = (struct ip6_hdr *)p->payload;
  IP6H_VTCFL_SET(ip6h, 6, 0, 0);
  IP6H_PLEN_SET(ip6h, (u16_t)(IP6_FRAG_HLEN + frag_payload_len));
  IP6H_NEXTH_SET(ip6h, IP6_NEXTH_FRAGMENT);
  IP6H_HOPLIM_SET(ip6h, 64);
  for (int i = 0; i < 4; ++i) {
    u32_t src_part = 0x20010db8;
    u32_t dst_part = 0x20010db9;
    if (size >= (size_t)(i * 4 + 4)) {
      src_part = ((u32_t)data[i * 4] << 24) |
                 ((u32_t)data[i * 4 + 1] << 16) |
                 ((u32_t)data[i * 4 + 2] << 8) |
                 (u32_t)data[i * 4 + 3];
    }
    if (size >= (size_t)(i * 4 + 20)) {
      dst_part = ((u32_t)data[i * 4 + 16] << 24) |
                 ((u32_t)data[i * 4 + 17] << 16) |
                 ((u32_t)data[i * 4 + 18] << 8) |
                 (u32_t)data[i * 4 + 19];
    }
    ip6h->src.addr[i] = lwip_htonl(src_part);
    ip6h->dest.addr[i] = lwip_htonl(dst_part);
  }

  struct ip6_frag_hdr *frag = (struct ip6_frag_hdr *)((uint8_t *)p->payload + IP6_HLEN);
  frag->_nexth = IP6_NEXTH_UDP;
  frag->reserved = 0;
  frag->_fragment_offset = lwip_htons(0);
  frag->_identification = lwip_htonl(0x11223344u);

  for (size_t i = 0; i < frag_payload_len; ++i) {
    ((uint8_t *)p->payload)[IP6_HLEN + IP6_FRAG_HLEN + i] =
        (size > (size_t)(20 + i)) ? data[20 + i] : 0;
  }

  IP_ADDR6(&ip_data.current_iphdr_src, 0x20010db8, 0, 0, 1);
  IP_ADDR6(&ip_data.current_iphdr_dest, 0x20010db8, 0, 0, 2);
  ip_data.current_ip6_header = ip6h;
  ip_data.current_ip_header_tot_len = (u16_t)(IP6_HLEN + IP6_FRAG_HLEN);

  if (pbuf_header(p, (s16_t)-IP6_HLEN) != 0) {
    pbuf_free(p);
    return;
  }
  (void)ip6_reass(p);
}

static void call_ip4_tcp_segment(const uint8_t *data, size_t size)
{
  uint8_t packet[20 + 20 + 128];
  size_t payload_len = 0;
  if (size > 16) {
    payload_len = size - 16;
    if (payload_len > 128) {
      payload_len = 128;
    }
  }
  const size_t total_len = 20 + 20 + payload_len;

  packet[0] = 0x45;
  packet[1] = 0x00;
  packet[2] = (uint8_t)((total_len >> 8) & 0xff);
  packet[3] = (uint8_t)(total_len & 0xff);
  packet[4] = 0x00;
  packet[5] = 0x00;
  packet[6] = 0x00;
  packet[7] = 0x00;
  packet[8] = 0x40;
  packet[9] = IP_PROTO_TCP;
  packet[10] = 0x00;
  packet[11] = 0x00;
  packet[12] = (size > 0) ? data[0] : 10;
  packet[13] = (size > 1) ? data[1] : 0;
  packet[14] = (size > 2) ? data[2] : 0;
  packet[15] = (size > 3) ? data[3] : 1;
  packet[16] = (size > 4) ? data[4] : 10;
  packet[17] = (size > 5) ? data[5] : 0;
  packet[18] = (size > 6) ? data[6] : 0;
  packet[19] = (size > 7) ? data[7] : 2;

  packet[20] = (size > 8) ? data[8] : 0x00;
  packet[21] = (size > 9) ? data[9] : 0x50;
  if ((size > 10) && (data[10] & 0x01)) {
    packet[22] = (uint8_t)((kTcpListenPort >> 8) & 0xff);
    packet[23] = (uint8_t)(kTcpListenPort & 0xff);
  } else {
    packet[22] = (size > 10) ? data[10] : 0x04;
    packet[23] = (size > 11) ? data[11] : 0xd2;
  }
  packet[24] = (size > 12) ? data[12] : 0x00;
  packet[25] = (size > 13) ? data[13] : 0x00;
  packet[26] = (size > 14) ? data[14] : 0x00;
  packet[27] = (size > 15) ? data[15] : 0x01;
  packet[28] = (size > 16) ? data[16] : 0x00;
  packet[29] = (size > 17) ? data[17] : 0x00;
  packet[30] = (size > 18) ? data[18] : 0x00;
  packet[31] = (size > 19) ? data[19] : 0x00;
  packet[32] = 0x50;
  packet[33] = (size > 20) ? (data[20] | 0x02) : 0x02; /* force SYN bit */
  packet[34] = (size > 21) ? data[21] : 0x72;
  packet[35] = (size > 22) ? data[22] : 0x10;
  packet[36] = 0x00;
  packet[37] = 0x00;
  packet[38] = 0x00;
  packet[39] = 0x00;

  if (payload_len > 0) {
    memcpy(packet + 40, data + 16, payload_len);
  }

  ensure_tcp_listener();
  struct pbuf *p = pbuf_from_bytes(packet, total_len);
  if (p == nullptr) {
    return;
  }
  err_t err = ip4_input(p, &net_test);
  if (err != ERR_OK) {
    pbuf_free(p);
  }
}

static void build_ipv6_packet(const uint8_t *data, size_t size,
                              uint8_t next_header, uint8_t *out, size_t *out_len)
{
  const size_t min_payload = (next_header == IP6_NEXTH_TCP) ? 20 :
                             (next_header == IP6_NEXTH_UDP) ? 8 :
                             8;
  const size_t max_payload = 512;
  size_t payload_len = size > max_payload ? max_payload : size;
  if (payload_len < min_payload) {
    payload_len = min_payload;
  }

  out[0] = 0x60;
  out[1] = 0x00;
  out[2] = 0x00;
  out[3] = 0x00;
  out[4] = (uint8_t)((payload_len >> 8) & 0xff);
  out[5] = (uint8_t)(payload_len & 0xff);
  out[6] = next_header;
  out[7] = 0x40;
  for (int i = 0; i < 16; ++i) {
    out[8 + i] = (size > (size_t)i) ? data[i] : 0x20;
    out[24 + i] = (size > (size_t)(i + 16)) ? data[i + 16] : 0x20;
  }

  size_t copy_len = size;
  if (copy_len > payload_len) {
    copy_len = payload_len;
  }
  if (copy_len > 0) {
    memcpy(out + 40, data, copy_len);
  }
  if (payload_len > copy_len) {
    memset(out + 40 + copy_len, 0, payload_len - copy_len);
  }

  *out_len = 40 + payload_len;
}

static void call_ip6_input(const uint8_t *data, size_t size)
{
  uint8_t packet[40 + 512];
  uint8_t next_header = IP6_NEXTH_ICMP6;
  if (size > 0) {
    switch (data[0] & 0x03) {
      case 0: next_header = IP6_NEXTH_UDP; break;
      case 1: next_header = IP6_NEXTH_TCP; break;
      default: next_header = IP6_NEXTH_ICMP6; break;
    }
  }
  size_t packet_len = 0;
  build_ipv6_packet(data + (size > 0 ? 1 : 0), size > 0 ? size - 1 : 0,
                    next_header, packet, &packet_len);

  struct pbuf *p = pbuf_from_bytes(packet, packet_len);
  if (p == nullptr) {
    return;
  }
  err_t err = ip6_input(p, &net_test);
  if (err != ERR_OK) {
    pbuf_free(p);
  }
}

static void call_etharp_input(const uint8_t *data, size_t size)
{
  uint8_t arp[28];
  memset(arp, 0, sizeof(arp));
  arp[0] = 0x00;
  arp[1] = 0x01;
  arp[2] = 0x08;
  arp[3] = 0x00;
  arp[4] = 0x06;
  arp[5] = 0x04;
  arp[6] = 0x00;
  arp[7] = 0x01;
  for (int i = 0; i < 6; ++i) {
    arp[8 + i] = (size > (size_t)i) ? data[i] : 0x11;
    arp[18 + i] = (size > (size_t)(i + 6)) ? data[i + 6] : 0x22;
  }
  for (int i = 0; i < 4; ++i) {
    arp[14 + i] = (size > (size_t)(i + 12)) ? data[i + 12] : 192;
    arp[24 + i] = (size > (size_t)(i + 16)) ? data[i + 16] : 10;
  }

  struct pbuf *p = pbuf_from_bytes(arp, sizeof(arp));
  if (p == nullptr) {
    return;
  }
  etharp_input(p, &net_test);
}

static void call_ip4_addr_helpers(const uint8_t *data, size_t size)
{
  char text_buf[64];
  ip4_addr_t addr;

  IP4_ADDR(&addr, 10, 0, 0, 1);
  if (size > 0) {
    int buflen = (int)((data[0] % (sizeof(text_buf) - 1)) + 1);
    ip4addr_ntoa_r(&addr, text_buf, buflen);
  }

  if (size > 1) {
    size_t copy_len = size - 1;
    if (copy_len >= sizeof(text_buf)) {
      copy_len = sizeof(text_buf) - 1;
    }
    memcpy(text_buf, data + 1, copy_len);
    text_buf[copy_len] = '\0';
    ip4addr_aton(text_buf, &addr);
  }

  if (size >= 6) {
    u32_t netmask = ((u32_t)data[2] << 24) |
                    ((u32_t)data[3] << 16) |
                    ((u32_t)data[4] << 8) |
                    (u32_t)data[5];
    (void)ip4_addr_netmask_valid(netmask);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  init_lwip_once();

  if (data == nullptr || size == 0) {
    return 0;
  }

  const uint8_t mode = data[0] & 0x03;
  const uint8_t *payload = data + 1;
  const size_t payload_len = size - 1;
  switch (mode) {
    case 0:
      call_ethernet_input(payload, payload_len);
      break;
    case 1:
      call_etharp_input(payload, payload_len);
      break;
    case 2:
      call_ip4_input(payload, payload_len);
      break;
    default:
      call_ip6_input(payload, payload_len);
      break;
  }

  if ((data[0] & 0x80) != 0) {
    call_ip4_addr_helpers(payload, payload_len);
  }
  if ((data[0] & 0x40) != 0) {
    call_ip4_icmp_echo(payload, payload_len);
  }
  if ((data[0] & 0x20) != 0) {
    call_ip4_tcp_syn(payload, payload_len);
  }
  if ((data[0] & 0x10) != 0) {
    call_ip4_tcp_segment(payload, payload_len);
  }
  if ((data[0] & 0x08) != 0) {
    call_tcp_controls(payload, payload_len);
  }
  if ((data[0] & 0x04) != 0) {
    call_ip6_icmp_echo(payload, payload_len);
  }
  if ((data[0] & 0x02) != 0) {
    call_tcp_send_data(payload, payload_len);
  }
  if ((data[0] & 0x01) != 0) {
    call_tcp_connect_output(payload, payload_len);
  }
  if (size > 3 && (data[1] & 0x40) != 0) {
    call_dhcp_cycle(payload + 2, size - 3);
  }
  if (size > 3 && (data[1] & 0x20) != 0) {
    call_dns_cycle(payload + 2, size - 3);
  }
  if (size > 3 && (data[1] & 0x10) != 0) {
    call_ip6_fragment_reass(payload + 2, size - 3);
  }

  sys_check_timeouts();
  return 0;
}
