/*
 * Experimental 6 GHz exposure to macOS (opt-in, default off).
 *
 * boot-args:
 *   itlwm_6ghz=1          show 6 GHz channels and BSSs to macOS
 *   itlwm_6ghz_flag=<n>   apple80211_channel flag for 6 GHz (default 0x2000)
 *   itlwm_6ghz_spec=<n>   chanspec band/width bits for 6 GHz (default 0x9000)
 *
 * The Apple values are not documented; the two tunables exist so they can be
 * tried without rebuilding.
 */
#ifndef Wifi6GHz_hpp
#define Wifi6GHz_hpp

#include <pexpert/pexpert.h>
#include <net80211/ieee80211_var.h>

struct Itlwm6GHz {
    bool enabled;
    uint32_t flag;
    uint32_t spec;
};

static inline const Itlwm6GHz &itlwm6GHz()
{
    static Itlwm6GHz cfg;
    static bool loaded = false;
    if (!loaded) {
        uint32_t v = 0;
        cfg.enabled = PE_parse_boot_argn("itlwm_6ghz", &v, sizeof(v)) && v == 1;
        cfg.flag = 0x2000;
        cfg.spec = 0x9000;
        if (PE_parse_boot_argn("itlwm_6ghz_flag", &v, sizeof(v)))
            cfg.flag = v;
        if (PE_parse_boot_argn("itlwm_6ghz_spec", &v, sizeof(v)))
            cfg.spec = v;
        loaded = true;
    }
    return cfg;
}

/* true when this channel must stay hidden from macOS */
static inline bool itlwm6GHzHidden(const struct ieee80211_channel *c)
{
    return c && c != IEEE80211_CHAN_ANYC && IEEE80211_IS_CHAN_6GHZ(c) && !itlwm6GHz().enabled;
}

static inline unsigned itlwm6GHzChanNum(struct ieee80211com *ic, const struct ieee80211_channel *c)
{
    return ieee80211_chan2hw(ic, c);
}

#endif
