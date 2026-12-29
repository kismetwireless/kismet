/* Tests for the its= regions (capture_linux_wifi/linux_its.c): the option's
 * value, channel numbers, and which channels a phy can use, with synthetic
 * frequency lists as nl80211 reports them.
 *
 *   make -C capture_linux_wifi its_region_test && test/linuxwifi_channels/its_region_test
 *   tools/unit.sh <tree> test/linuxwifi_channels/its_region_test.c \
 *       capture_linux_wifi/linux_its.c --flavor asan
 */

#include <stdio.h>
#include <string.h>

#include "../../capture_linux_wifi/linux_its.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        printf("FAIL: line %d: %s\n", __LINE__, #c); \
        failures++; \
    } \
} while (0)

#define NUM     7

static const unsigned int eu[NUM] = { 5860, 5870, 5880, 5890, 5900, 5910, 5920 };

static void test_region(void) {
    static const char *refused[] = { "true", "false", "us", "e", "eur", "", " eu", "eu ", "172" };
    char err[256];
    size_t i;

    CHECK(linux_its_find_region("eu", 2, err, sizeof(err)) != NULL);
    CHECK(linux_its_find_region("EU", 2, err, sizeof(err)) != NULL);
    /* Not terminated: the definition goes on */
    CHECK(linux_its_find_region("eu,name=x", 2, err, sizeof(err)) != NULL);

    for (i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        err[0] = 0;
        CHECK(linux_its_find_region(refused[i], strlen(refused[i]), err, sizeof(err)) == NULL);
        CHECK(strstr(err, "available: its=eu") != NULL);
    }

    /* Cut, not overrun */
    char small[8];
    CHECK(linux_its_find_region("x", 1, small, sizeof(small)) == NULL);
    CHECK(strlen(small) == sizeof(small) - 1);
}

static void test_channels(const struct linux_its_region *r) {
    unsigned int i;

    CHECK(r->nfreqs == NUM && r->nfreqs <= LINUX_ITS_MAX_CHANNELS);
    CHECK(r->default_freq == 5900);

    for (i = 0; i < NUM; i++) {
        CHECK(linux_its_channel_freq(r, 172 + i * 2) == eu[i]);
        CHECK(linux_its_channel_freq(r, eu[i]) == eu[i]);
    }

    CHECK(linux_its_channel_freq(r, 0) == 0);
    CHECK(linux_its_channel_freq(r, 36) == 0);
    CHECK(linux_its_channel_freq(r, 173) == 0);
    CHECK(linux_its_channel_freq(r, 186) == 0);
    CHECK(linux_its_channel_freq(r, 4920) == 0);
    CHECK(linux_its_channel_freq(r, 4294967295U) == 0);
}

static void test_parse(const struct linux_its_region *r) {
    static const char *good[] = { "180", "180W10", "180w10", "5900", "5900W10" };
    static const char *outside[] = { "", "x", "W10", "36", "36HT20", "181", "4900W10", "5905W10" };
    static const char *wrong[] = { "184x5", "180 ", "180,182", "180W1", "180W100", "180W5", "180HT20", "180HT40+",
        "180VHT80", "180W6e", "180W10 ", "180-5", "5900HT20" };
    char err[256];
    char longname[400];
    unsigned int freq;
    size_t i;

    for (i = 0; i < sizeof(good) / sizeof(good[0]); i++)
        CHECK(linux_its_parse_channel(r, good[i], &freq, err, sizeof(err)) == 1 && freq == 5900);

    for (i = 0; i < sizeof(outside) / sizeof(outside[0]); i++)
        CHECK(linux_its_parse_channel(r, outside[i], &freq, err, sizeof(err)) == 0);

    for (i = 0; i < sizeof(wrong) / sizeof(wrong[0]); i++) {
        err[0] = 0;
        CHECK(linux_its_parse_channel(r, wrong[i], &freq, err, sizeof(err)) == -1);
        CHECK(strstr(err, "10 MHz wide") != NULL);
    }

    /* The message stays whole */
    memset(longname, 'x', sizeof(longname) - 1);
    memcpy(longname, "180", 3);
    longname[sizeof(longname) - 1] = 0;
    CHECK(linux_its_parse_channel(r, longname, &freq, err, sizeof(err)) == -1);
    CHECK(strstr(err, "180W10") != NULL);
}

static void test_usable(const struct linux_its_region *r) {
    struct mac80211_freq_info f[NUM + 1];
    unsigned int usable[LINUX_ITS_MAX_CHANNELS];
    char err[256];
    int i;

    memset(f, 0, sizeof(f));
    f[0].freq = 5180;
    for (i = 0; i < NUM; i++)
        f[i + 1].freq = eu[i];

    CHECK(linux_its_usable(r, 1, f, NUM + 1, 5900, usable, err, sizeof(err)) == NUM);
    CHECK(memcmp(usable, eu, sizeof(eu)) == 0);

    /* No 10MHz support wins over anything else that is missing */
    CHECK(linux_its_usable(r, 0, f, NUM + 1, 5900, usable, err, sizeof(err)) == -1);
    CHECK(strstr(err, "10 MHz channels") != NULL && strstr(err, "driver") != NULL);
    CHECK(linux_its_usable(r, 0, NULL, 0, 5900, usable, err, sizeof(err)) == -1);
    CHECK(strstr(err, "10 MHz channels") != NULL);

    /* The driver has no 5.9GHz channels */
    CHECK(linux_its_usable(r, 1, f, 1, 5900, usable, err, sizeof(err)) == -1);
    CHECK(strstr(err, "5850-5925 MHz") != NULL && strstr(err, "driver") != NULL);
    CHECK(strstr(err, "regulatory") == NULL);
    CHECK(linux_its_usable(r, 1, NULL, 0, 0, usable, err, sizeof(err)) == -1);

    /* All of them disabled, or too narrow a rule for 10MHz */
    for (i = 1; i <= NUM; i++)
        f[i].flags = (i & 1) ? MAC80211_FREQ_DISABLED : MAC80211_FREQ_NO_10MHZ;
    CHECK(linux_its_usable(r, 1, f, NUM + 1, 5900, usable, err, sizeof(err)) == -1);
    CHECK(strstr(err, "5850-5925 MHz") != NULL && strstr(err, "regulatory domain") != NULL);
    CHECK(linux_its_usable(r, 1, f, NUM + 1, 0, usable, err, sizeof(err)) == -1);
    CHECK(strstr(err, "regulatory domain") != NULL);

    /* Some of them: enough, unless the source needs one of the others */
    f[2].flags = f[3].flags = 0;
    CHECK(linux_its_usable(r, 1, f, NUM + 1, 5870, usable, err, sizeof(err)) == 2);
    CHECK(usable[0] == 5870 && usable[1] == 5880);
    CHECK(linux_its_usable(r, 1, f, NUM + 1, 0, usable, err, sizeof(err)) == 2);
    CHECK(linux_its_usable(r, 1, f, NUM + 1, 5900, usable, err, sizeof(err)) == -1);
    CHECK(strstr(err, "regulatory domain") != NULL);

    /* HT flags don't matter to a 10MHz channel */
    f[5].flags = MAC80211_FREQ_NO_HT40PLUS | MAC80211_FREQ_NO_80MHZ | MAC80211_FREQ_NO_160MHZ;
    CHECK(linux_its_usable(r, 1, f, NUM + 1, 5900, usable, err, sizeof(err)) == 3);
}

int main(void) {
    char err[256];
    const struct linux_its_region *r = linux_its_find_region("eu", 2, err, sizeof(err));

    if (r == NULL) {
        printf("FAIL: no eu region\n");
        return 1;
    }

    test_region();
    test_channels(r);
    test_parse(r);
    test_usable(r);

    if (failures) {
        printf("%d failure(s)\n", failures);
        return 1;
    }

    printf("its regions: all tests passed\n");
    return 0;
}
