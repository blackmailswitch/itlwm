#ifndef _NET80211_IEEE80211_SAE_H_
#define _NET80211_IEEE80211_SAE_H_
#include <sys/types.h>
#ifdef __cplusplus
extern "C" {
#endif
#define IEEE80211_SAE_GRP_19 19
#define IEEE80211_SAE_SCALAR_LEN 32
#define IEEE80211_SAE_COORD_LEN 32
#define IEEE80211_SAE_ELEM_LEN 64
#define IEEE80211_SAE_CONFIRM_LEN 32
#define IEEE80211_SAE_MAX_TOKEN_LEN 255
#define IEEE80211_STATUS_ANTI_CLOGGING_TOKEN_REQ 76
enum ieee80211_sae_state { IEEE80211_SAE_NOTHING=0, IEEE80211_SAE_COMMITTED=1, IEEE80211_SAE_CONFIRMED=2, IEEE80211_SAE_ACCEPTED=3 };
struct ieee80211_sae_ctx {
    enum ieee80211_sae_state state; uint16_t group, send_confirm, peer_send_confirm; uint8_t sync;
    uint8_t own_rand[32], own_scalar[32], own_element[64], peer_scalar[32], peer_element[64];
    uint8_t kck[32], pmk[32], pmkid[16], token[IEEE80211_SAE_MAX_TOKEN_LEN]; size_t token_len;
};
struct ieee80211com; struct ieee80211_node;
int ieee80211_sae_start(struct ieee80211com *ic, struct ieee80211_node *ni);
int ieee80211_sae_recv_auth(struct ieee80211com *ic, struct ieee80211_node *ni, uint16_t seq, uint16_t status, const uint8_t *payload, size_t len);
void ieee80211_sae_reset(struct ieee80211_sae_ctx *ctx);
#ifdef __cplusplus
}
#endif
#endif
