/* SPDX-License-Identifier: MIT */
/* otPlatDiag* for ot-rcp on the soft core: OpenThread's factory diagnostics (OT_DIAGNOSTIC, the radio build's command
 * table in src/core/diags/factory_diags.cpp) answered over Spinel's NEST_STREAM_MFG, so a host's `diag start`,
 * `diag stats`, `diag rcpcaps` work as against any ot-rcp. Diag mode changes nothing on the radio here: the host runs
 * the statistics and sends the frames itself (RadioSpinel), the gateware keeps receiving and acknowledging as before.
 * `channel` and `power` are kept for the record only (the host moves the radio with PHY_CHAN / PHY_TX_POWER).
 * Not implemented, so OpenThread's weak defaults answer NOT_IMPLEMENTED after checking the arguments: continuous wave,
 * modulated stream, GPIO, raw power settings and the power-settings table (no test carriers from this radio through
 * Spinel; the transmitter's own tools and permits cover that). No platform commands (otPlatDiagProcess's weak default:
 * INVALID_COMMAND). */
#include <stdbool.h>
#include <stdint.h>
#include <openthread/platform/diag.h>
#include "otrcp.h"

static bool diag_mode;
static uint8_t diag_channel;
static int8_t diag_power;

void otPlatDiagSetOutputCallback(otInstance *aInstance, otPlatDiagOutputCallback aCallback, void *aContext)
{
    (void)aInstance;
    (void)aCallback;
    (void)aContext;
}

void otPlatDiagModeSet(bool aMode)
{
    diag_mode = aMode;
    otrcp_stats.diag_cmds++;
}

bool otPlatDiagModeGet(void) { return diag_mode; }

void otPlatDiagChannelSet(uint8_t aChannel) { diag_channel = aChannel; }

void otPlatDiagTxPowerSet(int8_t aTxPower) { diag_power = aTxPower; }

void otPlatDiagRadioReceived(otInstance *aInstance, otRadioFrame *aFrame, otError aError)
{
    (void)aInstance;
    (void)aFrame;
    (void)aError;
}

void otPlatDiagAlarmCallback(otInstance *aInstance) { (void)aInstance; }

/* for the bench and the status line */
uint8_t otrcp_diag_channel(void) { return diag_channel; }
int8_t otrcp_diag_power(void) { return diag_power; }
