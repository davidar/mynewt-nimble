/* SPDX-License-Identifier: MIT */
/* The transmitter's CW-like class (one frequency held longer than RFC_CW_RUN_US, or a raw frame whose
   deviation code is below RFC_CW_DEV_MIN_<rate code>: modulation index under 0.25): generated from the
   gateware's constants table, which checks this copy. The RfCat endpoint refuses what the RF permit would cut. */
#ifndef SDRSOC_RFCAT_LIMITS_H
#define SDRSOC_RFCAT_LIMITS_H
#define RFC_CW_RUN_US            160u
#define RFC_CW_DEV_MIN_0         32u
#define RFC_CW_DEV_MIN_1         64u
#define RFC_CW_DEV_MIN_2         16u
#define RFC_CW_DEV_MIN_3         8u
#endif
