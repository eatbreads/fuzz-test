#include <cstddef>
#include <cstdint>
#include <cstring>

#include "lwip/init.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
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

  netif_inited = 1;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  init_lwip_once();

  if (data == nullptr || size == 0) {
    return 0;
  }

  const size_t max_len = 2048;
  const size_t use_len = size > max_len ? max_len : size;
  struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)use_len, PBUF_POOL);
  if (p == nullptr) {
    return 0;
  }

  const uint8_t *cursor = data;
  for (struct pbuf *q = p; q != nullptr; q = q->next) {
    memcpy(q->payload, cursor, q->len);
    cursor += q->len;
  }

  err_t err = ethernet_input(p, &net_test);
  if (err != ERR_OK) {
    pbuf_free(p);
  }

  sys_check_timeouts();
  return 0;
}
