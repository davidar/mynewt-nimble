/* SPDX-License-Identifier: MIT */
/* OpenThread project configuration for ot-rcp on the soft core beside the NimBLE controller.
 * The gateware does the ACK turnaround, the frame-pending decision, CCA + CSMA-CA and the ACK wait; OpenThread's
 * SubMac does retransmissions, TX security (AES-CCM in software), timed TX and energy scans on top. */
#ifndef OPENTHREAD_RCP_CONFIG_H
#define OPENTHREAD_RCP_CONFIG_H

#define OPENTHREAD_CONFIG_PLATFORM_INFO "rv32-softcore"

/* logs: otPlatLog in ncp_base.cpp turns them into Spinel STREAM_LOG frames on the same transport */
#define OPENTHREAD_CONFIG_LOG_LEVEL OT_LOG_LEVEL_WARN
#define OPENTHREAD_CONFIG_LOG_PLATFORM 1

/* MAC split between gateware and software (see the platform's otPlatRadioGetCaps) */
#define OPENTHREAD_CONFIG_MAC_SOFTWARE_ACK_TIMEOUT_ENABLE 0
#define OPENTHREAD_CONFIG_MAC_SOFTWARE_CSMA_BACKOFF_ENABLE 0
#define OPENTHREAD_CONFIG_MAC_SOFTWARE_RETRANSMIT_ENABLE 1
#define OPENTHREAD_CONFIG_MAC_SOFTWARE_ENERGY_SCAN_ENABLE 1
#define OPENTHREAD_CONFIG_MAC_SOFTWARE_TX_SECURITY_ENABLE 1
#define OPENTHREAD_CONFIG_MAC_SOFTWARE_RETX_SECURITY_ENABLE 1
#define OPENTHREAD_CONFIG_MAC_SOFTWARE_TX_TIMING_ENABLE 1
#define OPENTHREAD_CONFIG_PLATFORM_USEC_TIMER_ENABLE 1

/* transport: HDLC-lite over the SoC's Spinel mailbox; one otPlatUartSend chunk becomes one packet (EOP) and, on
 * the network image, one UDP datagram, so keep it under the 1452-byte payload of a 1500-byte MTU */
#define OPENTHREAD_CONFIG_NCP_HDLC_ENABLE 1
#define OPENTHREAD_CONFIG_NCP_HDLC_TX_CHUNK_SIZE 1024    /* the mailbox needs an EOP at least every 1280 bytes */

#endif
