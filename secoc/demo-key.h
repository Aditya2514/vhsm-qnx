/* demo-key.h - vHSM for QNX: the shared demo key for ecu-tx / ecu-rx.
 *
 * DEMO ONLY. In a real vehicle the key is provisioned per ECU pair and never
 * appears in source code. The attacker program does NOT include this file:
 * it only ever sees frames on the bus.
 *
 * Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
 */
#ifndef DEMO_KEY_H
#define DEMO_KEY_H

#include <stdint.h>

static const uint8_t demo_key[16] = {
    0x76, 0x48, 0x53, 0x4d, 0x2d, 0x51, 0x4e, 0x58,      /* "vHSM-QNX" */
    0x2d, 0x53, 0x65, 0x63, 0x4f, 0x43, 0x2d, 0x31 };    /* "-SecOC-1" */

#define DEMO_DATA_ID 0x0123
#define DEMO_CAN_ID  0x123

#endif
