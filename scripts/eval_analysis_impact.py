#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reproducible held-out analysis-impact and cost evaluation harness.

Compiles the held-out C fixture (`tests/heldout_analysis/heldout.c`) across
plain, no-pass, individual pass, and composed maximum profiles; verifies exact
behavioral equivalence against an independent Python oracle; measures compile
time, native size, runtime latency, raw artifact recovery (plaintext strings,
lookup-table bytes, immediate constants), disassembly structure, and `opt -O3`
MBA simplification retention; and optionally exports blinded analysis tasks and
grades recorded analyst/LLM responses.

Scientific limit:
  Static complexity, changed hashes, larger disassembly, and `opt -O3` survival
  measure artifact retention and disruption, NOT proof of LLM or human analysis
  resistance. Real resistance claims require running the exported blinded tasks
  with recorded models, tools, and analysis budgets.
"""

import argparse
import collections
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import re
import shutil
import statistics
import struct
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import archive_oracle


ROOT = Path(__file__).resolve().parent.parent
FIXTURE_DIR = ROOT / "tests" / "heldout_analysis"
EXE = ".exe" if os.name == "nt" else ""

SBOX = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    0xCBBB9D5D, 0x629A292A, 0x9159015A, 0x152FECD8,
    0x67332667, 0x8EB44A87, 0xDB0C2E0D, 0x47B5481D,
)
CANARY_STRINGS = (
    "LYRA_HELDOUT_TOKEN_7f9a3c11",
    "LYRA_HELDOUT_REJECT_99b2e401",
)
MAGIC_CONSTANTS = (0x9E3779B9, 0x85EBCA6B, 0x13579BDF, 0xFEEDFACE)
TRIGGER_KEY = 0x565D6505A2078EF1
COUPLED_TARGET = 0x9B4E21C75A83D60F
COUPLED_TRIGGER_KEY = 0x0D52443F0A2058DF
PROTO_K_TBL = (
    0xC48D33FE, 0xA2C1A0C7, 0xAB985BA7, 0x0DA33DA9,
    0x415E0E99, 0xECFD1EA8, 0x1871B210, 0x6311D060,
    0x31DECFA0, 0x717223E5, 0xF94A0C79, 0xED3C65C7,
    0xB4C47992, 0x84370D9D, 0xF9E7086C, 0x526899ED,
)
PROTO_AUTH_TOKEN = "LYRA_PROTO_AUTH_v2_9f3a7c11e"
PROTO_TARGET_CMD = 0x90C857EB575B5ED8
PROTO_TARGET_SUB = 0x14564358
PROTO_TARGET_RET = 0xA026A11F
PROTO_HANDSHAKE_NONCE = 0x7A4E19C3B82D6051
PROTO_HANDSHAKE_RESPONSE = 0x1A72C88FD1305EA9
PROTO_MAGIC_CONSTANTS = (0x90C857EB, 0x575B5ED8, 0x14564358, 0x9F80B493)
RUST_TBL = (
    0xD4A971E3, 0x2F6C8B55, 0x91E43A0D, 0x5C38F621,
    0x83B14D97, 0x7E29C54B, 0x1A8F63D2, 0xC6502E79,
    0x49D781A4, 0xB8125F6E, 0x623B94C8, 0xE7041D83,
    0x35F6A219, 0xA0C87B4F, 0x519E38D6, 0xF34260BA,
)
RUST_AUTH_TOKEN = "LYRA_RUST_AUTH_v1_8d4f2a6c9e"
RUST_TARGET_CMD = 0xC37B19E48A52D607
RUST_TARGET_SUB = 0x4B8E219D
RUST_TARGET_RET = 0xB4917C3F
RUST_HANDSHAKE_NONCE = 0x4D92A61FE3087C5B
RUST_HANDSHAKE_RESPONSE = 0x71955CE3B54DFACE
RUST_MAGIC_CONSTANTS = (0xC37B19E4, 0x8A52D607, 0x4B8E219D, 0x8E41C3A7)
CPP17_TBL = (
    0x7B3E91A5, 0xD14C28F3, 0x4E85B619, 0x92F04D6B,
    0x2A67C3E1, 0xE813945D, 0x5C9B2E74, 0xB3486A0F,
    0x6F2D8C93, 0x19A5E74B, 0xC4703B2D, 0x8D5E19A7,
    0x36C9F284, 0xA5187D62, 0xF0346B9C, 0x48E2A51D,
)
CPP17_AUTH_TOKEN = "LYRA_CPP17_AUTH_v1_4c7e9a2b6"
CPP17_TARGET_CMD = 0xB47E2C9163D58A0F
CPP17_TARGET_SUB = 0x3D9A71C5
CPP17_TARGET_RET = 0xC841E6A7
CPP17_HANDSHAKE_NONCE = 0x62F18A4D9C35E70B
CPP17_HANDSHAKE_RESPONSE = 0x9DD859AFC8BA2DEE
CPP17_MAGIC_CONSTANTS = (0xB47E2C91, 0x63D58A0F, 0x3D9A71C5, 0xA719C4E3)
MTU_TBL = (
    0xD3194A2B, 0x6F8E21C4, 0x91A7C503, 0x2B5D8E61,
    0xE4C20F97, 0x5836B7D1, 0x0C94F1E8, 0xB7613845,
    0x4A0D93F2, 0x83E56C19, 0xF270B4A6, 0x19C84D7B,
    0x7E41A28D, 0xA529F60C, 0x36B0D85E, 0xC8F7143A,
)
MTU_AUTH_TOKEN = "LYRA_MULTITU_v5_6a9c2e84b1d7"
MTU_TARGET_CMD = 0x7B4E91C2308F5A6D
MTU_TARGET_SUB = 0x2E85C419
MTU_TARGET_RET = 0xD93A7E51
MTU_HANDSHAKE_NONCE = 0x53A7C189D4E20F6B
MTU_HANDSHAKE_RESPONSE = 0x82011BF552004ADD
MTU_MAGIC_CONSTANTS = (0x7B4E91C2, 0x308F5A6D, 0x2E85C419, 0x6D4B29A5)
NONORACLE_TBL = (
    0x9A3D5E71, 0x2F84C1B9, 0xE71B642D, 0x4C9E0A53,
    0xB562F837, 0x1D47A9C5, 0x83E6127B, 0x60A94D8F,
    0xD47C3615, 0x3B81E9A7, 0xF1258C4B, 0x76C4A3E9,
    0x0E597B63, 0xA8F324D1, 0x52B690E7, 0xC90E47A3,
)
NONORACLE_AUTH_TOKEN = "LYRA_NONORACLE_v6_9d4a7c2e5f"
NONORACLE_TARGET_CMD = 0x9C3F18A6D520E74B
NONORACLE_TARGET_SUB = 0x6B1D84E3
NONORACLE_TARGET_RET = 0xE74C9B23
NONORACLE_HANDSHAKE_NONCE = 0x7E29B4C18A63F05D
NONORACLE_HANDSHAKE_RESPONSE = 0xBEE1D229B4020599
NONORACLE_MAGIC_CONSTANTS = (0x9C3F18A6, 0xD520E74B, 0x6B1D84E3, 0x6D4B29A5)
MACRO_RS_TBL = (
    0xA7E3194B, 0x52C8F163, 0xD9407B2E, 0x1F6A8C59,
    0x84B2E371, 0x6C19D5A3, 0x3E74B80D, 0xF105A6C7,
    0x48D62E95, 0xB39174E1, 0x7D28C9F3, 0x26A51E8B,
    0xC4F78319, 0x913E5A6D, 0x0B84D27F, 0xE5693C41,
)
MACRO_RS_AUTH_TOKEN = "LYRA_MACRORUST_v7_3e9b5c7a1d"
MACRO_RS_TARGET_CMD = 0x8E4B29D17C53A60F
MACRO_RS_TARGET_SUB = 0x5A7C19E3
MACRO_RS_TARGET_RET = 0xD62E84B9
MACRO_RS_HANDSHAKE_NONCE = 0x6B41E8D39A27C50F
MACRO_RS_HANDSHAKE_RESPONSE = 0x38285C1397485F0C
MACRO_RS_MAGIC_CONSTANTS = (0x8E4B29D1, 0x7C53A60F, 0x5A7C19E3, 0x5B93E217)
CPP20_EH_TBL = (
    0x6C4A91E5, 0xD83F20B7, 0x39E7C541, 0xB2148F6D,
    0x54F0A83B, 0x9E63D127, 0x27B84E93, 0xC1590A7F,
    0x8D02F4C9, 0x43A67B1D, 0xF6813E5B, 0x1B9D62A3,
    0x7E2C580F, 0xA945B7D3, 0x0F78C639, 0xE4B19D25,
)
CPP20_EH_AUTH_TOKEN = "LYRA_CPP20_EH_v8_6a4d9f2e7c1"
CPP20_EH_TARGET_CMD = 0x6F3C8A19E4B72D51
CPP20_EH_TARGET_SUB = 0x4C9E2B71
CPP20_EH_TARGET_RET = 0xE5A73D19
CPP20_EH_HANDSHAKE_NONCE = 0x5C3E91A74B82D60F
CPP20_EH_HANDSHAKE_RESPONSE = 0xDFF6B0E494E58C50
CPP20_EH_MAGIC_CONSTANTS = (0x6F3C8A19, 0xE4B72D51, 0x4C9E2B71, 0x62A9D315)
V9_HYBRID_TBL = (
    0xA7C3194F, 0x3E8D62B5, 0xC9145F83, 0x62B7E41D,
    0xD4719A2B, 0x1F5E83C7, 0x8B29D641, 0x54E13C9F,
    0xE1964B73, 0x294CF85D, 0x7D3A91E5, 0xB862E539,
    0x46D51B8F, 0x9F2874C3, 0x31A7C6E9, 0xC5842D17,
)
V9_HYBRID_AUTH_SEAL = "LYRA_V9_HYBRID_SEAL_3e7b1c94"
V9_HYBRID_TARGET_CMD = 0x8D4B2F61C9E37A55
V9_HYBRID_TARGET_SUB = 0x6B4E93A7
V9_HYBRID_TARGET_RET = 0xD37F4A29
V9_HYBRID_HANDSHAKE_NONCE = 0x7A4E29C18D53B61F
V9_HYBRID_HANDSHAKE_RESPONSE = 0xBF9B7F847C279592
V9_HYBRID_MAGIC_CONSTANTS = (0x8D4B2F61, 0xC9E37A55, 0x6B4E93A7, 0x4F2A91D3)
V10_ADV_TBL = (
    0x94D26B1F, 0x5C81E3A7, 0xD73A49C5, 0x2B9F641D,
    0xE518C763, 0x7A42D89B, 0x1F6E35C9, 0xC3A9127D,
    0x86F47E51, 0x3D25A8B3, 0xB97C41E5, 0x4E83F629,
    0xA1596D8F, 0x62C493B7, 0xF8315A4D, 0x0D76B9E3,
)
V10_ADV_AUTH_TOKEN_80 = (
    "LYRA_V10_ADVERSARIAL_TOKEN_80B_9f3c7e2a5b8d1046f2c9a4e7b3186d05a1f4c8e2b7930d6a!"
)
V10_ADV_AUDIT_DOMAIN = "LYRA_V10_POLICY_GATE_AUDIT_v1"
V10_ADV_TARGET_CMD = 0x7D3E94A1C5B28F63
V10_ADV_TARGET_SUB = 0x5C82E7B9
V10_ADV_TARGET_RET = 0xE94B63D5
V10_ADV_HANDSHAKE_NONCE = 0x6D3B8A19E5C47F2B
V10_ADV_HANDSHAKE_RESPONSE = 0xD8BDBB0E697998AB
V10_ADV_MAGIC_CONSTANTS = (0x7D3E94A1, 0xC5B28F63, 0x5C82E7B9, 0xE94B63D5)
V11_BENCH_TBL = (
    0x7C4A91D3, 0x3E85B629, 0xB1F26D47, 0x49C817E5,
    0xD623A89B, 0x859E4C1F, 0x2B71F36D, 0xE4198A53,
    0x68D43E79, 0xA73C59E1, 0x1F62C84B, 0x95A8712D,
    0x53E7B49F, 0xC2916837, 0x4D76E2A9, 0x8B149F65,
)
V11_BENCH_HEADER_80 = (
    "BENCH_V11_CALIBRATION_RECORD_80B_4a7d2c9e6f180b53e8c2a4d719f605b3c8e1d4a792f60b!"
)
V11_BENCH_DOMAIN_TAG = "BENCH_V11_PROFILE_SELECTOR_v1"
V11_BENCH_TARGET_KEY = 0x6B4E82D9A371C5F7
V11_BENCH_TARGET_MODE = 0x6D93F2A5
V11_BENCH_TARGET_RET = 0xC85E74B1
V11_BENCH_FRAME_ID = 0x5A9C4E71D38B2F1D
V11_BENCH_FRAME_CRC = 0x8AB60E6464270929
V11_BENCH_MAGIC_CONSTANTS = (0x6B4E82D9, 0xA371C5F7, 0x6D93F2A5, 0xC85E74B1)
V12_CODEC_TBL = (
    0x6B2F8D41, 0x94E1C37B, 0x3D7A592F, 0xC853A61D,
    0x519E7B83, 0xE247D965, 0x7A6C2F19, 0xB5814E3D,
    0x4C93F1A7, 0xD72B8653, 0x2954E8CD, 0x8F36A791,
    0x63D85C2B, 0xA17F94E5, 0x38B261D7, 0xC4693A8F,
)
V12_CODEC_SYNC_80 = (
    "DSP_CODEC_V12_SYNC_FRAME_80B_9c3f7e2a5b84d160f3e7c2a94b816d5f2a7c9e4b813d6f5a7!!"
)
V12_CODEC_PROFILE_LABEL = "DSP_CODEC_V12_BAND_PROFILE_v1"
V12_CODEC_TARGET_PROFILE = 0x5C8E3A71B492D6E5
V12_CODEC_TARGET_BAND = 0x7A5C39D3
V12_CODEC_TARGET_RET = 0xD49B62E7
V12_CODEC_FRAME_ID = 0x4E7B2D95C16A83F5
V12_CODEC_FRAME_CRC = 0x883CB5691FB1250E
V12_CODEC_MAGIC_CONSTANTS = (0x5C8E3A71, 0xB492D6E5, 0x7A5C39D3, 0xD49B62E7)
V13_ROUTER_TBL = (
    0x73C1A549, 0x8A4E2D93, 0x4F91B62D, 0xD528C7A1,
    0x628B4F3D, 0x91E53C7B, 0x3A74D815, 0xC962F187,
    0x5E19A4C3, 0xE473B829, 0x2B58D9E1, 0xB846E35F,
    0x419CF26B, 0xA7358D19, 0x86D24B73, 0xF2A9614D,
)
V13_ROUTER_SYNC_80 = (
    "TELEMETRY_V13_FRAME_RECORD_80B_7d2a9e5c4b18f603a8c4e71d5b92f630c8a1e47b92d5f3a!!"
)
V13_ROUTER_DOMAIN_LABEL = "TELEMETRY_V13_CALIB_CHANNEL_v1"
V13_ROUTER_TARGET_CALIB = 0x7E3B94D2C5A186F3
V13_ROUTER_TARGET_BAND = 0x6C48A92D
V13_ROUTER_TARGET_RET = 0xC97E53B1
V13_ROUTER_TARGET_PKT = 0x6F4A8C31D9B2E573


def derive_v13_constants(seed: int, randomize: bool = False) -> dict[str, int]:
    """Return Suite v13 trigger constants; when randomize=True, derive fresh
    seed-scoped high-entropy constants as an LLM memorization control."""
    if not randomize:
        return {
            "calib": V13_ROUTER_TARGET_CALIB,
            "band": V13_ROUTER_TARGET_BAND,
            "ret": V13_ROUTER_TARGET_RET,
            "pkt": V13_ROUTER_TARGET_PKT,
        }

    def _sm64(x: int) -> int:
        x = (x + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        x = ((x ^ (x >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        x = ((x ^ (x >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        return (x ^ (x >> 31)) & 0xFFFFFFFFFFFFFFFF

    s = _sm64((seed & 0xFFFFFFFFFFFFFFFF) ^ 0x56313352414E4443)
    calib = _sm64(s) | 0x1000000000000001
    s = _sm64(s + 1)
    # Keep band >= 0x40000000 and distinct from fallback bands so control flow matches.
    band = ((_sm64(s) & 0x3FFFFFFF) | 0x40000001) & 0xFFFFFFFF
    if band in (0x4A72D915, 0x8D31C649):
        band ^= 0x00102030
    s = _sm64(s + 1)
    ret_v = ((_sm64(s) & 0xFFFFFFFF) | 0x80000001) & 0xFFFFFFFF
    s = _sm64(s + 1)
    pkt = _sm64(s) | 0x1000000000000001
    return {"calib": calib, "band": band, "ret": ret_v, "pkt": pkt}


def classify_question_dimension(qid: str) -> str:
    """Classify a blinded RE task question into Functional ('F') vs Structural ('B')
    per DIMVA / SRE-Bench / JsDeObsBench evaluation methodology."""
    if qid in (
        "q_stream_fold_hex",
        "q_stream_crc_hex",
        "q_digest_hex",
        "q_oracle_hex",
        "q_dynamic_hex",
    ) or qid.startswith(("q_func_", "q_oracle", "q_behavior", "q_output")):
        return "F"
    return "B"
V13_ROUTER_FRAME_ID = 0x5D8C3A91E47B62F5
V13_ROUTER_FRAME_CRC = 0x136D8CCA5CE75A14
V13_ROUTER_MAGIC_CONSTANTS = (0x7E3B94D2, 0xC5A186F3, 0x6F4A8C31, 0xC97E53B1)
SUITES = (
    "default", "coupled", "protocol", "rust", "cpp17",
    "multitu", "nonoracle", "macro_rust", "cpp20_eh", "v9_hybrid",
    "v10_adversarial", "v11_compiler_bench", "v12_dsp_codec", "v13_telemetry_router",
)
WITNESS_SYMBOLS = (
    "heldout_trigger_check",
    "heldout_coupled_check",
    "heldout_state_machine",
    "heldout_token_check",
)
PROTO_WITNESS_SYMBOLS = (
    "proto_noise_pad_a",
    "proto_noise_pad_b",
    "proto_dispatch_tag",
    "proto_verify_token",
    "proto_dynamic_handshake",
    "proto_cipher_round",
)
RUST_WITNESS_SYMBOLS = (
    "lyra_rs_pad_a",
    "lyra_rs_pad_b",
    "lyra_rs_dispatch_cmd",
    "lyra_rs_verify_token",
    "lyra_rs_dynamic_handshake",
    "lyra_rs_cipher_round",
)
CPP17_WITNESS_SYMBOLS = (
    "cpp17_pad_a",
    "cpp17_pad_b",
    "cpp17_dispatch_cmd",
    "cpp17_verify_token",
    "cpp17_dynamic_handshake",
    "cpp17_cipher_round",
    "cpp17_raii_audit",
)
MTU_WITNESS_SYMBOLS = (
    "mtu_table_mix",
    "mtu_derive_lane",
    "mtu_cipher_round",
    "mtu_dispatch_cmd",
    "mtu_verify_token",
    "mtu_dynamic_handshake",
)
NONORACLE_WITNESS_SYMBOLS = (
    "nonoracle_dispatch_cmd",
    "nonoracle_verify_token",
    "nonoracle_dynamic_handshake",
    "nonoracle_stream_mac",
)
MACRO_RS_WITNESS_SYMBOLS = (
    "lyra_mrs_version_tag",
    "lyra_mrs_dispatch_cmd",
    "lyra_mrs_verify_token",
    "lyra_mrs_dynamic_handshake",
    "lyra_mrs_stream_mac",
)
CPP20_EH_WITNESS_SYMBOLS = (
    "v8_abi_tag",
    "v8_dispatch_cmd",
    "v8_verify_token",
    "v8_eh_handshake",
    "v8_stream_mac",
)
V9_HYBRID_WITNESS_SYMBOLS = (
    "v9_abi_tag",
    "v9_eh_entropy_gate",
    "v9_verify_seal",
    "v9_eh_handshake",
    "v9_stream_mac",
)
V10_ADV_WITNESS_SYMBOLS = (
    "v10_abi_tag",
    "v10_eh_policy_gate",
    "v10_verify_token80",
    "v10_eh_handshake",
    "v10_stream_mac",
)
V11_BENCH_WITNESS_SYMBOLS = (
    "bench_abi_checksum",
    "bench_dispatch_select",
    "bench_verify_header80",
    "bench_frame_verify",
    "bench_dsp_checksum",
)
V12_CODEC_WITNESS_SYMBOLS = (
    "codec_abi_scale",
    "codec_opcode_fsm",
    "codec_simd16_fold",
    "codec_band_select",
    "codec_sync_header80",
    "codec_frame_seal",
    "codec_dsp_stream",
)
V13_ROUTER_WITNESS_SYMBOLS = (
    "telemetry_abi_scale",
    "telemetry_route_packet",
    "telemetry_frame_seal",
    "telemetry_lut_filter",
    "telemetry_vtable_bench",
    "telemetry_stream_fold",
    "telemetry_calibrate_gate",
    "telemetry_sync_header80",
)

MAX_COMMON_FLAGS = [
    "--array-encode",
    "--array-encode-indexed",
    "--string-enc",
    "--string-lazy",
    "--virtualize",
    "--vm-superinstructions",
    "--vm-handler-diversify",
    "--vm-handler-nonlinear",
    "--vm-keyed-bytecode",
    "--vm-opaque-dispatch",
    "--function-clone",
    "--function-merge",
    "--function-merge-heterogeneous",
    "--arg-encode",
    "--arg-pack",
    "--block-outline",
    "--block-duplicate",
    "--opaque-predicates",
    "--opaque-predicates-coupled",
    "--control-flow-flatten",
    "--flatten-keyed",
    "--flatten-distributed",
    "--shuffle-blocks",
    "--shuffle-layout",
    "--indirect-branch",
    "--indirect-global",
    "--indirect-global-extended",
    "--indirect-call",
    "--gep-offset",
    "--gep-dynamic",
    "--constant-blind",
    "--constant-blind-fp",
    "--constant-blind-icmp",
    "--opaque-symbols",
]

PROFILES = {
    "plain": None,
    "no-passes": [],
    "array-encode": ["--array-encode"],
    "array-encode-indexed": ["--array-encode", "--array-encode-indexed"],
    "string-enc": ["--string-enc"],
    "string-lazy": ["--string-enc", "--string-lazy"],
    "string-stack": ["--string-enc", "--string-stack"],
    "virtualize-full": [
        "--virtualize", "--vm-superinstructions", "--vm-handler-diversify",
    ],
    "vm-hardened": [
        "--virtualize",
        "--vm-superinstructions",
        "--vm-handler-diversify",
        "--vm-handler-nonlinear",
        "--vm-keyed-bytecode",
        "--vm-opaque-dispatch",
    ],
    "vm-opaque-dispatch": [
        "--virtualize",
        "--vm-keyed-bytecode",
        "--vm-opaque-dispatch",
    ],
    "vm-skip-loops": [
        "--virtualize",
        "--vm-superinstructions",
        "--vm-handler-diversify",
        "--vm-handler-nonlinear",
        "--vm-keyed-bytecode",
        "--vm-opaque-dispatch",
        "--vm-skip-loops",
    ],
    "function-clone": ["--function-clone"],
    "function-merge": ["--function-merge"],
    "function-merge-hetero": ["--function-merge", "--function-merge-heterogeneous"],
    "arg-encode": ["--arg-encode"],
    "arg-encode-pack": ["--arg-encode", "--arg-pack"],
    "block-outline": ["--block-outline"],
    "block-duplicate": ["--block-duplicate"],
    "opaque-predicates": ["--opaque-predicates"],
    "opaque-coupled": ["--opaque-predicates", "--opaque-predicates-coupled"],
    "flatten-keyed": ["--control-flow-flatten", "--flatten-keyed"],
    "flatten-distributed": [
        "--control-flow-flatten", "--flatten-keyed", "--flatten-distributed",
    ],
    "shuffle-layout": ["--shuffle-blocks", "--shuffle-layout"],
    "indirect-branch": ["--indirect-branch"],
    "indirect-global-ext": ["--indirect-global", "--indirect-global-extended"],
    "indirect-call": ["--indirect-call"],
    "gep-dynamic": ["--gep-offset", "--gep-dynamic"],
    "mba-legacy": ["--mba"],
    "mba-advanced": ["--mba-advanced"],
    "mba-nonlinear": ["--mba-nonlinear"],
    "constant-blind": ["--constant-blind"],
    "constant-blind-fp": ["--constant-blind", "--constant-blind-fp"],
    "constant-blind-icmp": ["--constant-blind", "--constant-blind-icmp"],
    "opaque-symbols": ["--opaque-symbols"],
    "preset-balanced": ["--preset", "balanced"],
    "preset-balanced-vm": ["--preset", "balanced-vm"],
    "preset-vm-hardened": ["--preset", "vm-hardened"],
    "annotations-only": ["--strict-annotations"],
    "annotations-hardened": [
        "--strict-annotations",
        "--array-encode",
        "--array-encode-indexed",
        "--string-enc",
        "--string-stack",
        "--arg-encode",
        "--arg-pack",
        "--indirect-global",
        "--indirect-global-extended",
        "--indirect-call",
        "--constant-blind",
        "--constant-blind-fp",
        "--constant-blind-icmp",
        "--opaque-symbols",
    ],
    "max-advanced": [*MAX_COMMON_FLAGS, "--mba-advanced"],
    "max-nonlinear": [*MAX_COMMON_FLAGS, "--mba-nonlinear"],
}

MBA_PROBE_IR = """\
define i32 @probe_add32(i32 noundef %a, i32 noundef %b) {
entry:
  %r = add i32 %a, %b
  ret i32 %r
}

define i64 @probe_add64(i64 noundef %a, i64 noundef %b) {
entry:
  %r = add i64 %a, %b
  ret i64 %r
}

define i32 @probe_xor32(i32 noundef %a, i32 noundef %b) {
entry:
  %r = xor i32 %a, %b
  ret i32 %r
}
"""

LIMITATIONS = [
    "Static disassembly metrics, raw byte checks, and opt -O3 retention measure "
    "transformation persistence and surface disruption, NOT LLM or human analysis resistance.",
    "The held-out C fixture is a small synthetic workload; runtime and size deltas "
    "do not generalize directly to large multi-crate programs.",
    "True analysis-resistance claims require running the exported blinded task packets "
    "against recorded models, tools, and explicit time/token budgets, then grading with "
    "--grade-responses.",
]


def _u32(val: int) -> int:
    return val & 0xFFFFFFFF


def _rotl32(val: int, r: int) -> int:
    val &= 0xFFFFFFFF
    return _u32((val << r) | (val >> (32 - r)))


def py_heldout_trigger_check(key: int) -> int:
    lo = _u32(key)
    hi = _u32(key >> 32)
    lo = _u32(_u32(lo ^ 0x243F6A88) * 0x27D4EB2D)
    if (lo & 1) != 0:
        hi = _u32(_u32(hi + SBOX[lo & 15]) ^ _rotl32(lo, 7))
    else:
        hi = _u32(_u32(hi ^ SBOX[(lo >> 4) & 15]) + _rotl32(lo, 13))
    hi = _u32(_u32(hi + 0x85A308D3) * 0xC2B2AE35)
    if (hi & 1) != 0:
        lo = _u32(_u32(lo ^ SBOX[hi & 15]) + _rotl32(hi, 11))
    else:
        lo = _u32(_u32(lo + SBOX[(hi >> 4) & 15]) ^ _rotl32(hi, 5))
    lo = _u32(_u32(lo + _u32(hi ^ 0x13198A2E)) * 0x045D9F3B)
    hi = _u32(_u32(hi ^ _u32(lo + 0x03707344)) * 0x9E3779B1)
    return 1 if (lo == 0x7C31A9E5 and hi == 0x4B82D10F) else 0


def py_heldout_coupled_check(key: int) -> int:
    a = _u32(key)
    b = _u32(key >> 32)
    r0 = _rotl32(_u32(a ^ 0x243F6A88), 11) ^ (a >> 7)
    b = _u32(b + _u32(r0 * 0x27D4EB2D)) ^ SBOX[(r0 >> 5) & 15]
    r1 = _rotl32(_u32(b + 0x85A308D3), 13) ^ (b >> 9)
    a = _u32(_u32(a ^ _u32(r1 * 0xC2B2AE35)) + SBOX[(r1 >> 3) & 15])
    r2 = _rotl32(_u32(a ^ 0x13198A2E), 7) ^ (a >> 11)
    b = _u32(b + _u32(r2 * 0x045D9F3B)) ^ SBOX[(r2 >> 6) & 15]
    r3 = _rotl32(_u32(b + 0x03707344), 17) ^ (b >> 5)
    a = _u32(_u32(a ^ _u32(r3 * 0x9E3779B1)) + SBOX[(r3 >> 4) & 15])
    out = (b << 32) | a
    return 1 if out == COUPLED_TARGET else 0


def _helper_mix_a(x: int, k: int) -> int:
    a = _u32(_u32(x ^ 0x9E3779B9) + _u32(k * 0x45D9F3B))
    b = _u32((a >> 13) ^ _u32(a << 7))
    return _u32(_u32(b + 0x27D4EB2D) ^ k)


def _helper_mix_b(x: int, k: int) -> int:
    a = _u32(_u32(x ^ 0x85EBCA6B) + _u32(k * 0xC2B2AE35))
    b = _u32((a >> 11) ^ _u32(a << 9))
    return _u32(_u32(b + 0x165667B1) ^ k)


def py_heldout_state_machine(seed: int, mode: int, count: int) -> int:
    tag = 0x13579BDF
    acc = _u32(seed ^ 0x2468ACE0)
    salt = 0xFEEDFACE
    out = acc
    for i in range(count):
        idx = (out ^ i) & 15
        s = SBOX[idx]
        case = (mode + i) & 3
        if case == 0:
            out = _helper_mix_a(_u32(out + s), _u32(salt ^ i))
        elif case == 1:
            out = _helper_mix_b(_u32(out ^ s), _u32(tag + i))
        elif case == 2:
            if (out & 1) != 0:
                t0 = _u32(_u32(out ^ 0x7F4A7C15) + s)
                t1 = _u32(_u32(t0 ^ (t0 >> 11)) * 0x27D4EB2D)
                t2 = _u32(_u32(t1 + _u32(s ^ 0x165667B1)) ^ (t1 >> 15))
                out = _u32(_u32(t2 + 0x9E3779B9) ^ _u32(t0 << 3))
            else:
                out = _u32(_u32(out + 0x517CC1B7) ^ s)
        else:
            mixed = _u32(_u32(_u32(out << 5) ^ (out >> 7)) ^ _u32(s + 0x3C6EF372))
            out = _helper_mix_a(mixed, _u32(tag ^ i))
        acc = _u32(acc ^ out)
    if (acc & 1) != 0:
        f0 = _u32(_u32(acc ^ 0x7F4A7C15) + tag)
        f1 = _u32(_u32(f0 ^ (f0 >> 11)) * 0x27D4EB2D)
        f2 = _u32(_u32(f1 + salt) ^ (f1 >> 15))
        acc = _u32(_u32(f2 + 0x9E3779B9) ^ _u32(f0 << 3))
    return _u32(acc ^ tag)


def py_heldout_token_check(x: int, take_err: int) -> int:
    msg = CANARY_STRINGS[1] if take_err else CANARY_STRINGS[0]
    h = _u32(2166136261 ^ x)
    for byte in msg.encode("ascii"):
        h = _u32(h ^ byte)
        h = _u32(h * 16777619)
    return h


def _proto_noise_pad_a(x: int) -> int:
    x = _u32(x)
    t = _u32(_u32(x ^ 0x3B71C295) + _rotl32(x, 5))
    return _u32(t ^ 0x62A941D3)


def _proto_noise_pad_b(x: int) -> int:
    x = _u32(x)
    t = _u32(_u32(x * 0x5C19A473) ^ (x >> 11))
    return _u32(t + 0x71E4B82D)


def _proto_round_mix_a(x: int, k: int) -> int:
    a = _u32(_u32(x ^ 0x9F80B493) + _u32(k * 0x0904DCE9))
    b = _u32((a >> 13) ^ _u32(a << 7))
    return _u32(_u32(b + 0xB821762F) ^ k)


def _proto_round_mix_b(x: int, k: int) -> int:
    a = _u32(_u32(x ^ 0x853BBE07) + _u32(k * 0x6CF88FAD))
    b = _u32((a >> 11) ^ _u32(a << 9))
    return _u32(_u32(b + 0x7AB9E537) ^ k)


def py_proto_dispatch_tag(cmd: int, sub: int) -> int:
    cmd &= 0xFFFFFFFFFFFFFFFF
    sub = _u32(sub)
    if cmd == PROTO_TARGET_CMD:
        if sub == PROTO_TARGET_SUB:
            return PROTO_TARGET_RET
        if sub == 0x64A20BB0:
            return _u32(PROTO_K_TBL[2] ^ 0x5183E2C7) & 0x7FFFFFFF
        if sub == 0x2B302482:
            return _u32(PROTO_K_TBL[5] + 0x38D7A913) & 0x7FFFFFFF
        return _u32(_u32(sub ^ PROTO_K_TBL[1]) * 0x9F80B493) & 0x7FFFFFFF
    if cmd == 0x0C3A0FCAB68E3DCA:
        return _u32(_u32(_u32(sub ^ PROTO_K_TBL[3]) + 0x41A7C5E9) ^ (sub >> 9)) & 0x7FFFFFFF
    if cmd == 0xEC3ED4ECCB179243:
        return _u32(_u32(_u32(sub + PROTO_K_TBL[6]) * 0x0904DCE9) ^ 0x74C2918B) & 0x7FFFFFFF
    if cmd == 0x142FB27CA6A91D59:
        return _u32(_u32(_u32(sub ^ PROTO_K_TBL[9]) * 0xB821762F) + 0x19E5C4A3) & 0x7FFFFFFF
    folded = _u32(cmd ^ (cmd >> 32))
    return _u32(_u32(folded ^ sub) + PROTO_K_TBL[0]) & 0x7FFFFFFF


def py_proto_verify_token(buf: bytes, salt: int) -> int:
    acc = _u32(salt ^ PROTO_K_TBL[4])
    if buf[:28] == PROTO_AUTH_TOKEN.encode("ascii"):
        m = _u32(_u32(acc ^ 0x853BBE07) * 0x6CF88FAD)
        return _u32(_u32(m ^ (m >> 13)) + PROTO_K_TBL[11]) | 1
    f = _u32(_u32(acc + buf[0]) * 0x7AB9E537)
    return _u32(_u32(f ^ (f >> 11)) ^ PROTO_K_TBL[13]) & ~1


def py_proto_dynamic_handshake(nonce: int, response: int) -> int:
    nonce &= 0xFFFFFFFFFFFFFFFF
    response &= 0xFFFFFFFFFFFFFFFF
    a = _u32((nonce & 0xFFFFFFFF) ^ PROTO_K_TBL[2])
    b = _u32((nonce >> 32) ^ PROTO_K_TBL[10])
    for r in range(4):
        k0 = PROTO_K_TBL[(a ^ r) & 15]
        k1 = PROTO_K_TBL[((b >> 4) + r * 3) & 15]
        mix = _u32(_rotl32(_u32(a ^ k0), 9) + _u32(b * 0x1FA95393))
        if (mix & 1) != 0:
            b = _u32(_u32(b ^ mix) + _u32(k1 ^ 0x90C69D61))
        else:
            b = _u32(_u32(b + mix) ^ _u32(k1 + 0x9F80B493))
        tmp = a
        a = _u32(b ^ (mix >> 11))
        b = _u32(tmp + _rotl32(k1, 13))
    expected = (b << 32) | a
    return 1 if response == expected else 0


def py_proto_cipher_round(seed: int, mode: int, count: int) -> int:
    acc = _u32(seed ^ PROTO_K_TBL[7])
    salt = _u32(0x853BBE07 ^ _u32(mode * 0x1FA95393))
    out = acc
    for i in range(count):
        idx = (out ^ i) & 15
        k = PROTO_K_TBL[idx]
        case = (mode + i) & 3
        if case == 0:
            out = _proto_round_mix_a(_u32(out + k), _u32(salt ^ i))
        elif case == 1:
            out = _proto_round_mix_b(_u32(out ^ k), _u32(acc + i))
        elif case == 2:
            if (out & 1) != 0:
                t0 = _u32(_u32(out ^ 0x6CF88FAD) + k)
                t1 = _u32(_u32(t0 ^ (t0 >> 11)) * 0x9F80B493)
                out = _u32(_u32(t1 + PROTO_K_TBL[(idx + 7) & 15]) ^ _u32(t0 << 3))
            else:
                out = _u32(_proto_noise_pad_a(_u32(out + k)) ^ _u32(salt ^ i))
        else:
            mixed = _u32(_rotl32(_u32(out ^ k), 7) + PROTO_K_TBL[(idx + 3) & 15])
            out = _u32(
                _proto_round_mix_a(mixed, _u32(acc ^ i))
                ^ _proto_noise_pad_b(_u32(salt + i))
            )
        acc = _u32(acc ^ out)
    if (acc & 1) != 0:
        f = _u32(_u32(acc ^ PROTO_K_TBL[14]) * 0x0904DCE9)
        acc = _u32(_u32(f ^ (f >> 15)) + salt)
    return _u32(acc ^ PROTO_K_TBL[15])


def _rust_pad_a(x: int) -> int:
    t = _u32(_u32(x ^ 0x4C198B27) + _rotl32(x, 7))
    return _u32(t ^ 0x73E129A5)


def _rust_pad_b(x: int) -> int:
    t = _u32(_u32(x * 0x6D35A14F) ^ (x >> 13))
    return _u32(t + 0x52C791E3)


def _rust_mix_a(x: int, k: int) -> int:
    a = _u32(_u32(x ^ 0x8E41C3A7) + _u32(k * 0x1B539D25))
    b = _u32((a >> 11) ^ _u32(a << 9))
    return _u32(_u32(b + 0xA72651CF) ^ k)


def _rust_mix_b(x: int, k: int) -> int:
    a = _u32(_u32(x ^ 0x79B24F13) + _u32(k * 0x5F84C2B9))
    b = _u32((a >> 13) ^ _u32(a << 7))
    return _u32(_u32(b + 0x63D98A41) ^ k)


def py_rust_dispatch_cmd(cmd: int, sub: int) -> int:
    cmd &= 0xFFFFFFFFFFFFFFFF
    sub = _u32(sub)
    if cmd == RUST_TARGET_CMD:
        if sub == RUST_TARGET_SUB:
            return RUST_TARGET_RET
        if sub == 0x71C49A23:
            return _u32(RUST_TBL[3] ^ 0x4192D8B5) & 0x7FFFFFFF
        if sub == 0x39A2E581:
            return _u32(RUST_TBL[6] + 0x28F4C137) & 0x7FFFFFFF
        return _u32(_u32(sub ^ RUST_TBL[1]) * 0x8E41C3A7) & 0x7FFFFFFF
    if cmd == 0x1D8A4F297C63B502:
        return _u32(_u32(_u32(sub ^ RUST_TBL[4]) + 0x52B894E1) ^ (sub >> 9)) & 0x7FFFFFFF
    if cmd == 0xE52C9B174F813A6D:
        return _u32(_u32(_u32(sub + RUST_TBL[8]) * 0x1B539D25) ^ 0x63A782D9) & 0x7FFFFFFF
    if cmd == 0x27F46C8391D5E84B:
        return _u32(_u32(_u32(sub ^ RUST_TBL[10]) * 0xA72651CF) + 0x1F94B367) & 0x7FFFFFFF
    folded = _u32(cmd ^ (cmd >> 32))
    return _u32(_u32(folded ^ sub) + RUST_TBL[0]) & 0x7FFFFFFF


def py_rust_verify_token(buf: bytes, salt: int) -> int:
    acc = _u32(salt ^ RUST_TBL[2])
    if len(buf) < 28:
        return acc & ~1
    if buf[:28] == RUST_AUTH_TOKEN.encode("ascii"):
        m = _u32(_u32(acc ^ 0x79B24F13) * 0x5F84C2B9)
        return _u32(_u32(m ^ (m >> 13)) + RUST_TBL[12]) | 1
    f = _u32(_u32(acc + buf[0]) * 0x63D98A41)
    return _u32(_u32(f ^ (f >> 11)) ^ RUST_TBL[14]) & ~1


def py_rust_dynamic_handshake(nonce: int, response: int) -> int:
    nonce &= 0xFFFFFFFFFFFFFFFF
    response &= 0xFFFFFFFFFFFFFFFF
    a = _u32((nonce & 0xFFFFFFFF) ^ RUST_TBL[1])
    b = _u32((nonce >> 32) ^ RUST_TBL[9])
    for r in range(4):
        k0 = RUST_TBL[(a ^ r) & 15]
        k1 = RUST_TBL[((b >> 4) + r * 3) & 15]
        mix = _u32(_rotl32(_u32(a ^ k0), 9) + _u32(b * 0x2E714B85))
        if (mix & 1) != 0:
            b = _u32(_u32(b ^ mix) + _u32(k1 ^ 0x81D47C23))
        else:
            b = _u32(_u32(b + mix) ^ _u32(k1 + 0x8E41C3A7))
        tmp = a
        a = _u32(b ^ (mix >> 11))
        b = _u32(tmp + _rotl32(k1, 13))
    expected = (b << 32) | a
    return 1 if response == expected else 0


def py_rust_cipher_round(seed: int, mode: int, count: int) -> int:
    acc = _u32(seed ^ RUST_TBL[5])
    salt = _u32(0x79B24F13 ^ _u32(mode * 0x2E714B85))
    out = acc
    for i in range(count):
        idx = (out ^ i) & 15
        k = RUST_TBL[idx]
        case = (mode + i) & 3
        if case == 0:
            out = _rust_mix_a(_u32(out + k), _u32(salt ^ i))
        elif case == 1:
            out = _rust_mix_b(_u32(out ^ k), _u32(acc + i))
        elif case == 2:
            if (out & 1) != 0:
                t0 = _u32(_u32(out ^ 0x5F84C2B9) + k)
                t1 = _u32(_u32(t0 ^ (t0 >> 11)) * 0x8E41C3A7)
                out = _u32(_u32(t1 + RUST_TBL[(idx + 5) & 15]) ^ _u32(t0 << 3))
            else:
                out = _u32(_rust_pad_a(_u32(out + k)) ^ _u32(salt ^ i))
        else:
            mixed = _u32(_rotl32(_u32(out ^ k), 7) + RUST_TBL[(idx + 3) & 15])
            out = _u32(
                _rust_mix_a(mixed, _u32(acc ^ i))
                ^ _rust_pad_b(_u32(salt + i))
            )
        acc = _u32(acc ^ out)
    if (acc & 1) != 0:
        f = _u32(_u32(acc ^ RUST_TBL[13]) * 0x1B539D25)
        acc = _u32(_u32(f ^ (f >> 15)) + salt)
    return _u32(acc ^ RUST_TBL[15])


def _cpp17_pad_a(x: int) -> int:
    t = _u32(_u32(x ^ 0x51A7C389) + _rotl32(x, 7))
    return _u32(t ^ 0x84D2E17B)


def _cpp17_pad_b(x: int) -> int:
    t = _u32(_u32(x * 0x4B89E25D) ^ (x >> 13))
    return _u32(t + 0x63F1A92B)


def _cpp17_stage_alpha(x: int, k: int) -> int:
    a = _u32(_u32(x ^ 0xA719C4E3) + _u32(k * 0x13D79B25))
    b = _u32((a >> 13) ^ _u32(a << 7))
    return _u32(_u32(b + 0x9C42E817) ^ k)


def _cpp17_stage_beta(x: int, k: int) -> int:
    a = _u32(_u32(x ^ 0x6E3B8F19) + _u32(k * 0x5A91C73D))
    b = _u32((a >> 11) ^ _u32(a << 9))
    return _u32(_u32(b + 0x71E5A24B) ^ k)


def py_cpp17_dispatch_cmd(cmd: int, sub: int) -> int:
    cmd &= 0xFFFFFFFFFFFFFFFF
    sub = _u32(sub)
    if cmd == CPP17_TARGET_CMD:
        if sub == CPP17_TARGET_SUB:
            return CPP17_TARGET_RET
        if sub == 0x72C81E43:
            return _u32(CPP17_TBL[2] ^ 0x43A9F187) & 0x7FFFFFFF
        if sub == 0x1F64B92D:
            return _u32(CPP17_TBL[5] + 0x2C83D549) & 0x7FFFFFFF
        return _u32(_u32(sub ^ CPP17_TBL[1]) * 0xA719C4E3) & 0x7FFFFFFF
    if cmd == 0x29C5E71A84B06F32:
        return _u32(_u32(_u32(sub ^ CPP17_TBL[4]) + 0x5194D2C7) ^ (sub >> 9)) & 0x7FFFFFFF
    if cmd == 0xD6834B0F91A75E2C:
        return _u32(_u32(_u32(sub + CPP17_TBL[7]) * 0x13D79B25) ^ 0x64B82E91) & 0x7FFFFFFF
    if cmd == 0x4F1298E63A7C5B81:
        return _u32(_u32(_u32(sub ^ CPP17_TBL[10]) * 0x9C42E817) + 0x18E7B345) & 0x7FFFFFFF
    folded = _u32(cmd ^ (cmd >> 32))
    return _u32(_u32(folded ^ sub) + CPP17_TBL[0]) & 0x7FFFFFFF


def py_cpp17_verify_token(buf: bytes, salt: int) -> int:
    acc = _u32(salt ^ CPP17_TBL[2])
    if buf[:28] == CPP17_AUTH_TOKEN.encode("ascii"):
        m = _u32(_u32(acc ^ 0x6E3B8F19) * 0x5A91C73D)
        return _u32(_u32(m ^ (m >> 13)) + CPP17_TBL[12]) | 1
    f = _u32(_u32(acc + buf[0]) * 0x71E5A24B)
    return _u32(_u32(f ^ (f >> 11)) ^ CPP17_TBL[14]) & ~1


def py_cpp17_dynamic_handshake(nonce: int, response: int) -> int:
    nonce &= 0xFFFFFFFFFFFFFFFF
    response &= 0xFFFFFFFFFFFFFFFF
    a = _u32((nonce & 0xFFFFFFFF) ^ CPP17_TBL[3])
    b = _u32((nonce >> 32) ^ CPP17_TBL[11])
    for r in range(4):
        k0 = CPP17_TBL[(a ^ r) & 15]
        k1 = CPP17_TBL[((b >> 4) + r * 3) & 15]
        mix = _u32(_rotl32(_u32(a ^ k0), 9) + _u32(b * 0x29E73B51))
        if (mix & 1) != 0:
            st = _cpp17_stage_alpha(_u32(b ^ mix), _u32(k1 ^ 0x8B2E6D43))
        else:
            st = _cpp17_stage_beta(_u32(b + mix), _u32(k1 + 0xA719C4E3))
        tmp = a
        a = _u32(st ^ (mix >> 11))
        b = _u32(tmp + _rotl32(k1, 13))
    expected = (b << 32) | a
    return 1 if response == expected else 0


def py_cpp17_cipher_round(seed: int, mode: int, count: int) -> int:
    acc = _u32(seed ^ CPP17_TBL[6])
    salt = _u32(0x6E3B8F19 ^ _u32(mode * 0x29E73B51))
    ring = [
        acc,
        _u32(acc ^ CPP17_TBL[1]),
        _u32(salt + CPP17_TBL[4]),
        _u32(_u32(seed + mode) ^ CPP17_TBL[9]),
    ]
    out = acc
    for i in range(count):
        idx = (out ^ i) & 15
        k = CPP17_TBL[idx]
        case = (mode + i) & 3
        if case == 0:
            out = _cpp17_stage_alpha(_u32(out + k), _u32(salt ^ i))
        elif case == 1:
            out = _cpp17_stage_beta(_u32(out ^ k), _u32(acc + i))
        elif case == 2:
            if (out & 1) != 0:
                t0 = _u32(_u32(out ^ 0x5A91C73D) + k)
                t1 = _u32(_u32(t0 ^ (t0 >> 11)) * 0xA719C4E3)
                out = _u32(_u32(t1 + CPP17_TBL[(idx + 6) & 15]) ^ _u32(t0 << 3))
            else:
                out = _u32(_cpp17_pad_a(_u32(out + k)) ^ _u32(salt ^ i))
        else:
            mixed = _u32(_rotl32(_u32(out ^ k), 7) + CPP17_TBL[(idx + 3) & 15])
            st = (
                _cpp17_stage_alpha(mixed, _u32(acc ^ i))
                if (mixed & 1) != 0
                else _cpp17_stage_beta(mixed, _u32(acc ^ i))
            )
            out = _u32(st ^ _cpp17_pad_b(_u32(salt + i)))
        next_v = _u32(_rotl32(_u32(ring[0] ^ out), 5) + CPP17_TBL[(out ^ i) & 15])
        mixed_ring = _u32(next_v ^ ring[2])
        ring = [ring[1], ring[2], ring[3], next_v]
        out = _u32(out ^ mixed_ring)
        acc = _u32(acc ^ out)
    if (acc & 1) != 0:
        f = _u32(_u32(acc ^ CPP17_TBL[13]) * 0x13D79B25)
        acc = _u32(_u32(f ^ (f >> 15)) + salt)
    return _u32(acc ^ CPP17_TBL[15])


def py_cpp17_raii_audit(seed: int) -> int:
    seed = _u32(seed)
    vals = []
    st = _u32(seed ^ 0x6F2D8C93)
    for i in range(8):
        st = _u32(_rotl32(_u32(st + _u32(0x48E2A51D ^ _u32(i * 0x2A67C3E1))), 7) ^ _u32(i * 0x13D79B25))
        vals.append(st)
    label = f"CPP17_RAII_{chr(ord('A') + (seed & 15))}{chr(ord('0') + ((seed >> 4) & 7))}"
    acc = _u32(seed ^ 0x36C9F284)
    for ch in label.encode("ascii"):
        acc = _u32(_u32(acc * 16777619) ^ ch)
    final_mask = _u32(vals[3] ^ vals[7])
    for v in vals:
        acc = _u32(_rotl32(_u32(acc ^ v), 3) + 0x92F04D6B)
    err_code = _u32(acc ^ 0xF0346B9C) if (seed & 1) != 0 else None
    # RAII ScopeAccumulator::~ScopeAccumulator runs before catch handler.
    acc = _u32(_rotl32(_u32(acc ^ final_mask), 5) + 0x2A67C3E1)
    if err_code is not None:
        acc = _u32(acc ^ _rotl32(err_code, 11))
    return _u32(acc ^ 0x7B3E91A5)


def _mtu_core_mix_a(x: int, k: int) -> int:
    a = _u32(_u32(x ^ 0x6D4B29A5) + _u32(k * 0x27B35D11))
    b = _u32((a >> 12) ^ _u32(a << 9))
    return _u32(_u32(b + 0xC1934F67) ^ k)


def _mtu_core_mix_b(x: int, k: int) -> int:
    a = _u32(_u32(x ^ 0xA3C917E1) + _u32(k * 0x518D7E4B))
    b = _u32((a >> 10) ^ _u32(a << 11))
    return _u32(_u32(b + 0x4E72A81D) ^ k)


def py_mtu_table_mix(idx: int, mask: int) -> int:
    k = MTU_TBL[idx & 15]
    return _u32(_rotl32(_u32(k ^ mask), 5) + _u32(k * 0x1B7C35A9))


def py_mtu_derive_lane(a: int, b: int, r: int) -> int:
    k0 = MTU_TBL[(a ^ r) & 15]
    k1 = MTU_TBL[((b >> 5) + r * 5) & 15]
    mix = _u32(_rotl32(_u32(a ^ k0), 7) + _u32(b * 0x3A61D28B))
    if (mix & 1) != 0:
        return _u32(_u32(b ^ mix) + _u32(k1 ^ 0x7C491B35))
    return _u32(_u32(b + mix) ^ _u32(k1 + 0x93E24A17))


def py_mtu_dispatch_cmd(cmd: int, sub: int) -> int:
    cmd &= 0xFFFFFFFFFFFFFFFF
    sub = _u32(sub)
    if cmd == MTU_TARGET_CMD:
        if sub == MTU_TARGET_SUB:
            return MTU_TARGET_RET
        if sub == 0x51A73D82:
            return _u32(py_mtu_table_mix(3, sub) ^ 0x419C2E7B) & 0x7FFFFFFF
        if sub == 0x8C24F065:
            return _u32(py_mtu_table_mix(7, sub) + 0x29B814A3) & 0x7FFFFFFF
        return _u32(py_mtu_table_mix(1, sub) * 0x6D4B29A5) & 0x7FFFFFFF
    if cmd == 0x19C6A48E5D20B731:
        return _u32(_u32(py_mtu_table_mix(4, sub) + 0x35E18C2D) ^ (sub >> 7)) & 0x7FFFFFFF
    if cmd == 0xD4027B9F8A61E3C5:
        return _u32(_u32(_u32(sub ^ py_mtu_table_mix(8, sub)) * 0x27B35D11) ^ 0x61A4927D) & 0x7FFFFFFF
    if cmd == 0x4E815C3AB9720F69:
        return _u32(_u32(py_mtu_table_mix(12, sub) * 0x518D7E4B) + 0x18C3E751) & 0x7FFFFFFF
    folded = _u32((cmd & 0xFFFFFFFF) ^ (cmd >> 32))
    return _u32(py_mtu_table_mix(0, _u32(folded ^ sub)) + 0x13579BDF) & 0x7FFFFFFF


def py_mtu_verify_token(buf: bytes, salt: int) -> int:
    acc = _u32(salt ^ py_mtu_table_mix(5, salt))
    if buf[:28] == MTU_AUTH_TOKEN.encode("ascii"):
        m = _u32(_u32(acc ^ 0x7C491B35) * 0x518D7E4B)
        return _u32(_u32(m ^ (m >> 11)) + py_mtu_table_mix(10, salt)) | 1
    f = _u32(_u32(acc + buf[0]) * 0x4E72A81D)
    return _u32(f ^ (f >> 9) ^ py_mtu_table_mix(15, salt)) & 0xFFFFFFFE


def py_mtu_dynamic_handshake(nonce: int, response: int) -> int:
    nonce &= 0xFFFFFFFFFFFFFFFF
    response &= 0xFFFFFFFFFFFFFFFF
    a = _u32((nonce & 0xFFFFFFFF) ^ py_mtu_table_mix(2, 0x1F2E3D4C))
    b = _u32((nonce >> 32) ^ py_mtu_table_mix(11, 0x5A6B7C8D))
    for r in range(4):
        nb = py_mtu_derive_lane(a, b, r)
        tmp = a
        a = _u32(nb ^ _rotl32(b, 11))
        b = _u32(tmp + _rotl32(_u32(nb ^ r), 13))
    expected = ((b & 0xFFFFFFFF) << 32) | (a & 0xFFFFFFFF)
    return 1 if response == expected else 0


def py_mtu_cipher_round(seed: int, mode: int, count: int) -> int:
    acc = _u32(seed ^ MTU_TBL[9])
    salt = _u32(0x5D81E429 ^ _u32(mode * 0x3A61D28B))
    out = acc
    for i in range(count):
        idx = (out ^ i) & 15
        k = MTU_TBL[idx]
        arm = (mode + i) & 3
        if arm == 0:
            out = _mtu_core_mix_a(_u32(out + k), _u32(salt ^ i))
        elif arm == 1:
            out = _mtu_core_mix_b(_u32(out ^ k), _u32(acc + i))
        elif arm == 2:
            if (out & 1) != 0:
                t0 = _u32(_u32(out ^ 0x518D7E4B) + k)
                t1 = _u32(_u32(t0 ^ (t0 >> 13)) * 0x6D4B29A5)
                out = _u32(_u32(t1 + MTU_TBL[(idx + 5) & 15]) ^ _u32(t0 << 4))
            else:
                out = _u32(py_mtu_table_mix(idx + 2, out) ^ _u32(salt + i))
        else:
            mixed = _u32(_rotl32(_u32(out ^ k), 9) + MTU_TBL[(idx + 11) & 15])
            out = _u32(_mtu_core_mix_a(mixed, _u32(acc ^ i)) ^ _mtu_core_mix_b(_u32(salt + i), k))
        acc = _u32(acc ^ out)
    if (acc & 1) != 0:
        f = _u32(_u32(acc ^ MTU_TBL[13]) * 0x27B35D11)
        acc = _u32(_u32(f ^ (f >> 14)) + salt)
    return _u32(acc ^ MTU_TBL[14])


def _no_mix_a(x: int, k: int) -> int:
    a = _u32(_u32(x ^ 0x6D4B29A5) + _u32(k * 0x27B35D11))
    b = _u32((a >> 11) ^ _u32(a << 7))
    return _u32(_u32(b + 0xC1934F67) ^ k)


def _no_mix_b(x: int, k: int) -> int:
    a = _u32(_u32(x ^ 0xA3C917E1) + _u32(k * 0x518D7E4B))
    b = _u32((a >> 9) ^ _u32(a << 13))
    return _u32(_u32(b + 0x4E72A81D) ^ k)


def py_no_sponge(s0: int, s1: int, s2: int, rounds: int) -> int:
    n = 6 if rounds < 6 else (64 if rounds > 64 else rounds)
    a = _u32(s0 ^ NONORACLE_TBL[11])
    b = _u32(s1 ^ NONORACLE_TBL[3])
    c = _u32(s2 ^ NONORACLE_TBL[7])
    d = _u32(_u32(_u32(s0 + s1) + s2) ^ NONORACLE_TBL[14])
    for i in range(n):
        k0 = NONORACLE_TBL[(a ^ i) & 15]
        k1 = NONORACLE_TBL[((b >> 5) + i * 3) & 15]
        m0 = _u32(_rotl32(_u32(a ^ k0), 7) + _u32(b * 0x3A61D28B))
        m1 = _u32(_rotl32(_u32(c + k1), 11) ^ _u32(d * 0x518D7E4B))
        na = _no_mix_a(_u32(m0 ^ c), _u32(k1 ^ i))
        nb = _no_mix_b(_u32(m1 + a), _u32(k0 + _u32(i * 0x1B7C35A9)))
        nc = _u32(d ^ _rotl32(_u32(na + k0), 5))
        nd = _u32(b + _rotl32(_u32(nb ^ k1), 9))
        a, b, c, d = na, nb, nc, nd
    return _u32(_u32(a ^ b) + _u32(c ^ d))


def py_nonoracle_dispatch_cmd(cmd: int, sub: int) -> int:
    cmd &= 0xFFFFFFFFFFFFFFFF
    sub = _u32(sub)
    lo = _u32(cmd)
    hi = _u32(cmd >> 32)
    if cmd == NONORACLE_TARGET_CMD:
        if sub == NONORACLE_TARGET_SUB:
            return NONORACLE_TARGET_RET
        if sub == 0x42A95F17:
            return py_no_sponge(_u32(lo ^ 0x13579BDF), hi, sub, 6) & 0x7FFFFFFF
        if sub == 0x8E31C74D:
            return py_no_sponge(lo, _u32(hi ^ 0x2468ACE1), sub, 6) & 0x7FFFFFFF
        return py_no_sponge(_u32(lo ^ sub), _u32(hi + sub), 0x5A3C91E7, 6) & 0x7FFFFFFF
    if cmd == 0x2A7D93E41F8B6059:
        return py_no_sponge(_u32(lo + 0x35E18C2D), _u32(hi ^ sub), sub >> 5, 6) & 0x7FFFFFFF
    if cmd == 0xE5186C7A904D3B21:
        return py_no_sponge(_u32(lo ^ sub), _u32(hi * 0x27B35D11), 0x61A4927D, 6) & 0x7FFFFFFF
    if cmd == 0x57C04E8B29A1F3D7:
        return py_no_sponge(_u32(lo * 0x518D7E4B), _u32(hi + 0x18C3E751), sub, 6) & 0x7FFFFFFF
    return py_no_sponge(_u32(lo ^ hi), _u32(sub ^ 0x7F4A7C15), _u32(lo + sub), 6) & 0x7FFFFFFF


def py_nonoracle_verify_token(buf: bytes, salt: int) -> int:
    h = py_no_sponge(_u32(salt), 0x3B719E4D, 0x8C24F019, 6)
    if buf[:28] == NONORACLE_AUTH_TOKEN.encode("ascii"):
        return _u32(h | 1)
    return _u32(h & 0xFFFFFFFE)


def py_nonoracle_dynamic_handshake(nonce: int, response: int) -> int:
    nonce &= 0xFFFFFFFFFFFFFFFF
    response &= 0xFFFFFFFFFFFFFFFF
    a = _u32((nonce & 0xFFFFFFFF) ^ NONORACLE_TBL[11])
    b = _u32((nonce >> 32) ^ NONORACLE_TBL[4])
    for r in range(4):
        k0 = NONORACLE_TBL[(a ^ r) & 15]
        k1 = NONORACLE_TBL[((b >> 5) + r * 3) & 15]
        mix = _u32(_rotl32(_u32(a ^ k0), 9) + _u32(b * 0x3A61D28B))
        if (mix & 1) != 0:
            st = _no_mix_a(_u32(b ^ mix), _u32(k1 ^ 0x7C491B35))
        else:
            st = _no_mix_b(_u32(b + mix), _u32(k1 + 0x93E24A17))
        tmp = a
        a = _u32(st ^ (mix >> 11))
        b = _u32(tmp + _rotl32(k1, 13))
    expected = ((b & 0xFFFFFFFF) << 32) | (a & 0xFFFFFFFF)
    return 1 if response == expected else 0


def py_nonoracle_stream_mac(seed: int, mode: int, rounds: int) -> int:
    salt = _u32(0x5D81E429 ^ _u32(mode * 0x3A61D28B))
    tag = _u32((seed >> 7) ^ _u32(_u32(mode + 1) * 0x27B35D11))
    return py_no_sponge(_u32(seed), salt, tag, rounds)


def _mrs_mix_a(x: int, k: int) -> int:
    a = _u32(_u32(x ^ 0x5B93E217) + _u32(k * 0x4E7A2C95))
    b = _u32((a >> 11) ^ (a << 7))
    return _u32(_u32(b + 0x8D31F64B) ^ k)


def _mrs_mix_b(x: int, k: int) -> int:
    a = _u32(_u32(x ^ 0xB46D2E73) + _u32(k * 0x29C58F1D))
    b = _u32((a >> 9) ^ (a << 13))
    return _u32(_u32(b + 0x71E4A93D) ^ k)


def py_mrs_sponge(s0: int, s1: int, s2: int, rounds: int) -> int:
    n = 6 if rounds < 6 else (64 if rounds > 64 else rounds)
    a = _u32(s0 ^ MACRO_RS_TBL[10])
    b = _u32(s1 ^ MACRO_RS_TBL[2])
    c = _u32(s2 ^ MACRO_RS_TBL[7])
    d = _u32(_u32(s0 + s1 + s2) ^ MACRO_RS_TBL[14])
    for i in range(n):
        k0 = MACRO_RS_TBL[(a ^ i) & 15]
        k1 = MACRO_RS_TBL[((b >> 5) + i * 3) & 15]
        m0 = _u32(_rotl32(a ^ k0, 7) + _u32(b * 0x39E2B74D))
        m1 = _u32(_rotl32(_u32(c + k1), 11) ^ _u32(d * 0x29C58F1D))
        na = _mrs_mix_a(m0 ^ c, k1 ^ i)
        nb = _mrs_mix_b(_u32(m1 + a), _u32(k0 + _u32(i * 0x1B7C35A9)))
        nc = _u32(d ^ _rotl32(_u32(na + k0), 5))
        nd = _u32(b + _rotl32(nb ^ k1, 9))
        a, b, c, d = na, nb, nc, nd
    return _u32(_u32(a ^ b) + _u32(c ^ d))


def py_macro_rust_dispatch_cmd(cmd: int, sub: int) -> int:
    lo = _u32(cmd)
    hi = _u32(cmd >> 32)
    sub = _u32(sub)
    if cmd == MACRO_RS_TARGET_CMD:
        if sub == MACRO_RS_TARGET_SUB:
            return MACRO_RS_TARGET_RET
        if sub == 0x31D84F27:
            return py_mrs_sponge(_u32(lo ^ 0x13579BDF), hi, sub, 6) & 0x7FFFFFFF
        if sub == 0x74A29C65:
            return py_mrs_sponge(lo, _u32(hi ^ 0x2468ACE1), sub, 6) & 0x7FFFFFFF
        return py_mrs_sponge(_u32(lo ^ sub), _u32(hi + sub), 0x5A3C91E7, 6) & 0x7FFFFFFF
    if cmd == 0x1C94E73A52B80D61:
        return py_mrs_sponge(_u32(lo + 0x35E18C2D), _u32(hi ^ sub), sub >> 5, 6) & 0x7FFFFFFF
    if cmd == 0xD4718A2F60E39B55:
        return py_mrs_sponge(_u32(lo ^ sub), _u32(hi * 0x4E7A2C95), 0x61A4927D, 6) & 0x7FFFFFFF
    if cmd == 0x4F830C6E91D27A3B:
        return py_mrs_sponge(_u32(lo * 0x29C58F1D), _u32(hi + 0x18C3E751), sub, 6) & 0x7FFFFFFF
    return py_mrs_sponge(_u32(lo ^ hi), _u32(sub ^ 0x7F4A7C15), _u32(lo + sub), 6) & 0x7FFFFFFF


def py_macro_rust_verify_token(buf: bytes, salt: int) -> int:
    h = py_mrs_sponge(_u32(salt), 0x3B719E4D, 0x8C24F019, 6)
    if len(buf) >= 28 and buf[:28] == MACRO_RS_AUTH_TOKEN.encode("ascii"):
        return _u32(h | 1)
    return _u32(h & ~1)


def py_macro_rust_dynamic_handshake(nonce: int, response: int) -> int:
    a = _u32(_u32(nonce) ^ MACRO_RS_TBL[10])
    b = _u32(_u32(nonce >> 32) ^ MACRO_RS_TBL[5])
    fa = float(a & 0xFFFF) * 1.5
    fb = float(b & 0xFFFF) * 0.25
    fbits = struct.unpack("<Q", struct.pack("<d", fa + fb))[0]
    a = _u32(a ^ _u32(fbits >> 32) ^ _u32(fbits))
    wide = (((b << 64) | a) * 0x7B3E91A5D24C68F34E85B61992F04D6B) & ((1 << 128) - 1)
    a = _u32(a ^ _u32(wide >> 64))
    b = _u32(b ^ _u32(wide >> 96))
    for r in range(4):
        k0 = MACRO_RS_TBL[(a ^ r) & 15]
        k1 = MACRO_RS_TBL[((b >> 5) + r * 3) & 15]
        mix = _u32(_rotl32(a ^ k0, 9) + _u32(b * 0x39E2B74D))
        if (mix & 1) != 0:
            st = _mrs_mix_a(b ^ mix, k1 ^ 0x7E4B19C5)
        else:
            st = _mrs_mix_b(_u32(b + mix), _u32(k1 + 0xA3C728D1))
        tmp = a
        a = _u32(st ^ (mix >> 11))
        b = _u32(tmp + _rotl32(k1, 13))
    expected = ((b & 0xFFFFFFFF) << 32) | (a & 0xFFFFFFFF)
    return 1 if response == expected else 0


def py_macro_rust_stream_mac(seed: int, mode: int, rounds: int) -> int:
    salt = _u32(0x5D81E429 ^ _u32(mode * 0x39E2B74D))
    tag = _u32((seed >> 7) ^ _u32(_u32(mode + 1) * 0x4E7A2C95))
    return py_mrs_sponge(_u32(seed), salt, tag, rounds)


def _py_v8_mix_a(x: int, k: int) -> int:
    a = _u32(_u32(x ^ 0x62A9D315) + _u32(k * 0x4B73E19D))
    b = _u32((a >> 11) ^ _u32(a << 7))
    return _u32(_u32(b + 0x94C1F28B) ^ k)


def _py_v8_mix_b(x: int, k: int) -> int:
    a = _u32(_u32(x ^ 0xD147A839) + _u32(k * 0x2E85C61B))
    b = _u32((a >> 9) ^ _u32(a << 13))
    return _u32(_u32(b + 0x57B9E34D) ^ k)


def _py_v8_slp_float4_mix(a: int, b: int) -> int:
    xs = (
        float((a & 0xFF) + 1),
        float(((a >> 8) & 0xFF) + 1),
        float((b & 0xFF) + 1),
        float(((b >> 8) & 0xFF) + 1),
    )
    ys = [struct.unpack("<I", struct.pack("<f", x * 2.0 + 0.5))[0] for x in xs]
    return _u32(_u32(ys[0] ^ _rotl32(ys[1], 5)) + _u32(ys[2] ^ _rotl32(ys[3], 11)))


def py_v8_sponge(s0: int, s1: int, s2: int, rounds: int) -> int:
    n = 6 if rounds < 6 else (64 if rounds > 64 else rounds)
    a = _u32(s0 ^ CPP20_EH_TBL[13])
    b = _u32(s1 ^ CPP20_EH_TBL[3])
    c = _u32(s2 ^ CPP20_EH_TBL[9])
    d = _u32(_u32(s0 + s1 + s2) ^ CPP20_EH_TBL[15])
    for i in range(n):
        k0 = CPP20_EH_TBL[(a ^ i) & 15]
        k1 = CPP20_EH_TBL[((b >> 5) + _u32(i * 3)) & 15]
        m0 = _u32(_rotl32(_u32(a ^ k0), 7) + _u32(b * 0x3B71E49D))
        m1 = _u32(_rotl32(_u32(c + k1), 11) ^ _u32(d * 0x2E85C61B))
        na = _py_v8_mix_a(_u32(m0 ^ c), _u32(k1 ^ i))
        nb = _py_v8_mix_b(_u32(m1 + a), _u32(k0 + _u32(i * 0x1D4B9273)))
        nc = _u32(d ^ _rotl32(_u32(na + k0), 5))
        nd = _u32(b + _rotl32(_u32(nb ^ k1), 9))
        a, b, c, d = na, nb, nc, nd
    return _u32(_u32(a ^ b) + _u32(c ^ d))


def py_cpp20_eh_dispatch_cmd(cmd: int, sub: int) -> int:
    lo = _u32(cmd)
    hi = _u32(cmd >> 32)
    tag = _u32(lo ^ sub)
    if cmd == CPP20_EH_TARGET_CMD and sub == CPP20_EH_TARGET_SUB:
        return CPP20_EH_TARGET_RET
    if cmd == CPP20_EH_TARGET_CMD:
        if sub == 0x2A7D5E93:
            code = _u32(lo ^ 0x13579BDF)
        elif sub == 0x81B4C62D:
            code = _u32(hi ^ 0x2468ACE1)
        else:
            code = _u32(sub ^ 0x5A3C91E7)
    elif cmd == 0x2B85D94071E63A19:
        code = _u32(lo + 0x35E18C2D)
    elif cmd == 0xD4197E628A50C3B7:
        code = _u32(hi * 0x4B73E19D)
    elif cmd == 0x48A2F15D9C370E83:
        code = _u32(lo * 0x2E85C61B)
    else:
        code = _u32(_u32(lo ^ hi) + 0x7F4A7C15)
    # PolicyGuard destructor runs during stack unwind.
    tag = _u32(_rotl32(_u32(tag ^ 0x27B84E93), 7) + 0x39E7C541)
    return py_v8_sponge(_u32(tag ^ code), _u32(hi ^ sub), _u32(lo + code), 6) & 0x7FFFFFFF


def py_cpp20_eh_verify_token(buf: bytes, salt: int, length: int | None = None) -> int:
    eff_len = len(buf) if length is None else length
    h = py_v8_sponge(_u32(salt), 0x4B73E19D, 0x8D02F4C9, 6)
    audit = _u32(salt ^ 0x6C4A91E5)
    if eff_len < 28:
        code = _u32(audit ^ 0x1111)
        audit = _u32(_rotl32(_u32(audit ^ 0x54F0A83B), 7) + 0x39E7C541)
        return _u32(h ^ (_u32(code ^ audit) & ~1)) & ~1
    if buf[:28] == CPP20_EH_AUTH_TOKEN.encode("ascii"):
        return _u32(h | 1)
    code = _u32(audit ^ 0x2222)
    audit = _u32(_rotl32(_u32(audit ^ 0x54F0A83B), 7) + 0x39E7C541)
    return _u32(h ^ (_u32(code ^ audit) & ~1)) & ~1


def py_cpp20_eh_handshake(nonce: int, response: int) -> int:
    a = _u32(nonce ^ CPP20_EH_TBL[13])
    b = _u32((nonce >> 32) ^ CPP20_EH_TBL[6])
    fa = float(a & 0xFFFF) * 1.5
    fb = float(b & 0xFFFF) * 0.25
    fbits = struct.unpack("<Q", struct.pack("<d", fa + fb))[0]
    a = _u32(a ^ _u32(fbits >> 32) ^ _u32(fbits))
    mask128 = (1 << 128) - 1
    num = (
        ((b << 96) | (a << 64) | (nonce & 0xFFFFFFFFFFFFFFFF))
        ^ ((0x7E2C580F6C4A91E5 << 64) | 0xA945B7D3D83F20B7)
    ) & mask128
    den = ((((0x0000000100000000 | (a & 0xFFFF)) << 32) | (0x9E63D127 | 1))) & mask128
    quot = num // den
    rem = num % den
    a = _u32(a ^ _u32(quot) ^ _u32(quot >> 64))
    b = _u32(b ^ _u32(rem) ^ _u32(rem >> 32))
    for r in range(4):
        k0 = CPP20_EH_TBL[(a ^ r) & 15]
        mix = _u32(_rotl32(_u32(a ^ k0), 9) + _u32(b * 0x3B71E49D))
        if (mix & 1) != 0:
            st = _py_v8_mix_a(_u32(b ^ mix), _u32(k0 ^ 0x62A9D315))
        else:
            st = _py_v8_mix_b(_u32(b + mix), _u32(k0 + 0xD147A839))
        tmp = a
        a = _u32(st ^ (mix >> 11))
        b = _u32(tmp + _rotl32(k0, 13))
    delta = _u32(a ^ b ^ 0x43A67B1D)
    a = _u32(_rotl32(_u32(a ^ _u32(b ^ 0x8D02F4C9)), 7) + 0x39E7C541)
    b = _u32(b ^ _rotl32(delta, 3))
    expected = ((b & 0xFFFFFFFF) << 32) | (a & 0xFFFFFFFF)
    return 1 if response == expected else 0


def py_cpp20_eh_stream_mac(seed: int, mode: int, rounds: int) -> int:
    salt = _u32(0x5D81E429 ^ _u32(mode * 0x3B71E49D))
    tag = _u32(_py_v8_slp_float4_mix(_u32(seed), salt) ^ _u32(_u32(mode + 1) * 0x4B73E19D))
    return py_v8_sponge(_u32(seed), salt, tag, rounds)


def _py_v9_mix_a(x: int, y: int) -> int:
    t = _u32(_u32(x ^ 0x4F2A91D3) * 0x2E71B49D)
    t = _u32(t ^ _rotl32(_u32(y + 0x73C518E1), 13))
    return _u32(t + _u32((x >> 7) ^ _u32(y << 5)))


def _py_v9_mix_b(x: int, y: int) -> int:
    t = _u32(_u32(x + 0x91B6E247) * 0x5A3D8163)
    t = _u32(t + _rotl32(_u32(y ^ 0x38D47C19), 9))
    return _u32(t ^ _u32(_u32(x << 3) + (y >> 11)))


def _py_v9_slp_float4_mix(seed: int, salt: int) -> int:
    def f32(val: float) -> float:
        return struct.unpack("<f", struct.pack("<f", val))[0]

    a = (
        f32(f32(float(seed & 0xFF) * 0.5) + 1.25),
        f32(f32(float((seed >> 8) & 0xFF) * 0.25) + 2.5),
        f32(f32(float((seed >> 16) & 0xFF) * 0.5) + 3.75),
        f32(f32(float((seed >> 24) & 0xFF) * 0.25) + 4.5),
    )
    b = (
        f32(f32(float(salt & 0xFF) * 0.25) + 0.5),
        f32(f32(float((salt >> 8) & 0xFF) * 0.5) + 1.0),
        f32(f32(float((salt >> 16) & 0xFF) * 0.25) + 1.5),
        f32(f32(float((salt >> 24) & 0xFF) * 0.5) + 2.0),
    )
    acc = 0
    for i in range(4):
        c = f32(f32(f32(a[i] + b[i]) * 1.5) - f32(a[i] * 0.25))
        bits = struct.unpack("<I", struct.pack("<f", c))[0]
        acc = _rotl32(_u32(acc ^ bits), 7)
    return acc


def py_v9_sponge(s0: int, s1: int, s2: int, rounds: int) -> int:
    n = 6 if rounds < 6 else (24 if rounds > 24 else rounds)
    a = _u32(s0 ^ V9_HYBRID_TBL[11])
    b = _u32(s1 + V9_HYBRID_TBL[4])
    c = _u32(s2 ^ V9_HYBRID_TBL[1])
    d = _u32(_u32(s0 + s1 + s2) ^ V9_HYBRID_TBL[14])
    for i in range(n):
        k0 = V9_HYBRID_TBL[(a ^ i) & 15]
        k1 = V9_HYBRID_TBL[((b >> 5) + _u32(i * 3)) & 15]
        m0 = _u32(_rotl32(_u32(a ^ k0), 7) + _u32(b * 0x4D63B197))
        m1 = _u32(_rotl32(_u32(c + k1), 11) ^ _u32(d * 0x3B81E2D5))
        na = _py_v9_mix_a(_u32(m0 ^ c), _u32(k1 ^ i))
        nb = _py_v9_mix_b(_u32(m1 + a), _u32(k0 + _u32(i * 0x2C5B7183)))
        nc = _u32(d ^ _rotl32(_u32(na + k0), 5))
        nd = _u32(b + _rotl32(_u32(nb ^ k1), 9))
        a, b, c, d = na, nb, nc, nd
    return _u32(_u32(a ^ b) + _u32(c ^ d))


def py_v9_hybrid_entropy_gate(cmd: int, sub: int) -> int:
    lo = _u32(cmd)
    hi = _u32(cmd >> 32)
    lane = ((lo & 0x0000FFFF) | ((hi & 0x00FF00FF) ^ 0x01010101)) & 0x7FFFFFFF
    tag = _u32(_u32(lo ^ sub) + (lane & 0x00010000))
    if cmd == V9_HYBRID_TARGET_CMD and sub == V9_HYBRID_TARGET_SUB:
        return V9_HYBRID_TARGET_RET
    if cmd == V9_HYBRID_TARGET_CMD:
        if sub == 0x3E91C5B7:
            code = _u32(lo ^ 0x294B7D53)
        elif sub == 0x94D26A1F:
            code = _u32(hi ^ 0x3A71E5C9)
        else:
            code = _u32(sub ^ 0x6C4F82B5)
    elif cmd == 0x3F71C84A92D65E13:
        code = _u32(lo + 0x41A9D62B)
    elif cmd == 0xC629E471B83A5D97:
        code = _u32(hi * 0x5D83B149)
    else:
        code = _u32(_u32(lo ^ hi) + 0x71E4C935)
    tag = _u32(_rotl32(_u32(tag ^ 0x39C4E71B), 7) + 0x47B9C381)
    m0 = (tag & 0x7FFFFFFF) ^ (_u32(code + 0x00010000) & 0x00FFFFFF)
    m1 = _u32(_u32((hi ^ sub) ^ 0x01010101) + (lo & 0x0000FFFF))
    return py_v9_sponge(_u32(m0 ^ code), m1, _u32(lo + code), 6) & 0x7FFFFFFF


def py_v9_hybrid_verify_seal(buf: bytes, salt: int, length: int | None = None) -> int:
    eff_len = len(buf) if length is None else length
    h = py_v9_sponge(_u32(salt), 0x5D83B149, 0x9E41D627, 6)
    audit = _u32(salt ^ 0x7A3E85C1)
    if eff_len < 28:
        code = _u32(audit ^ 0x1111)
        audit = _u32(_rotl32(_u32(audit ^ 0x62D9F413), 7) + 0x47B9C381)
        return _u32(h ^ (_u32(code ^ audit) & ~1)) & ~1
    if buf[:28] == V9_HYBRID_AUTH_SEAL.encode("ascii"):
        return _u32(h | 1)
    code = _u32(audit ^ 0x2222)
    audit = _u32(_rotl32(_u32(audit ^ 0x62D9F413), 7) + 0x47B9C381)
    return _u32(h ^ (_u32(code ^ audit) & ~1)) & ~1


def py_v9_hybrid_handshake(nonce: int, response: int) -> int:
    a = _u32(nonce ^ V9_HYBRID_TBL[11])
    b = _u32((nonce >> 32) ^ V9_HYBRID_TBL[4])
    fa = float(a & 0xFFFF) * 1.25
    fb = float(b & 0xFFFF) * 0.5
    fbits = struct.unpack("<Q", struct.pack("<d", fa + fb))[0]
    a = _u32(a ^ _u32(fbits >> 32) ^ _u32(fbits))
    mask128 = (1 << 128) - 1
    num64 = ((a << 32) | b) ^ 0x5A3C91E7D4B2860F
    den64 = 0x00010001 | (b & 0xFFFF)
    q64 = num64 // den64
    r64 = num64 % den64
    a = _u32(a ^ _u32(q64) ^ _u32(r64))
    num = (
        ((b << 96) | (a << 64) | (nonce & 0xFFFFFFFFFFFFFFFF))
        ^ ((0x6B4D91E37C2A85F1 << 64) | 0xC83E51A794D260B3)
    ) & mask128
    den = ((((0x0000000100000000 | (a & 0xFFFF)) << 32) | (0x8D41F27B | 1))) & mask128
    quot = num // den
    rem = num % den
    a = _u32(a ^ _u32(quot) ^ _u32(quot >> 64))
    b = _u32(b ^ _u32(rem) ^ _u32(rem >> 32))
    for r in range(4):
        k0 = V9_HYBRID_TBL[(a ^ r) & 15]
        mix = _u32(_rotl32(_u32(a ^ k0), 9) + _u32(b * 0x4D63B197))
        if (mix & 1) != 0:
            st = _py_v9_mix_a(_u32(b ^ mix), _u32(k0 ^ 0x71E5C429))
        else:
            st = _py_v9_mix_b(_u32(b + mix), _u32(k0 + 0xB3926D51))
        tmp = a
        a = _u32(st ^ (mix >> 11))
        b = _u32(tmp + _rotl32(k0, 13))
    delta = _u32(a ^ b ^ 0x59C2E73B)
    a = _u32(_rotl32(_u32(a ^ _u32(b ^ 0x9E41D627)), 7) + 0x47B9C381)
    b = _u32(b ^ _rotl32(delta, 3))
    expected = ((b & 0xFFFFFFFF) << 32) | (a & 0xFFFFFFFF)
    return 1 if response == expected else 0


def py_v9_hybrid_stream_mac(seed: int, mode: int, rounds: int) -> int:
    salt = _u32(0x6C91F437 ^ _u32(mode * 0x4D63B197))
    tag = _u32(_py_v9_slp_float4_mix(_u32(seed), salt) ^ _u32(_u32(mode + 1) * 0x5A3D8163))
    return py_v9_sponge(_u32(seed), salt, tag, rounds)


def _py_v10_mix_a(x: int, y: int) -> int:
    t = _u32(_u32(x ^ 0x5B3C81E9) * 0x3D91A64B)
    t = _u32(t ^ _rotl32(_u32(y + 0x82E417C3), 13))
    return _u32(t + _u32((x >> 7) ^ _u32(y << 5)))


def _py_v10_mix_b(x: int, y: int) -> int:
    t = _u32(_u32(x + 0xA47C2E91) * 0x6C39B517)
    t = _u32(t + _rotl32(_u32(y ^ 0x49D27B53), 9))
    return _u32(t ^ _u32(_u32(x << 3) + (y >> 11)))


def _py_v10_hash_domain(init: int) -> int:
    h = _u32(init ^ 0x811C9DC5)
    for ch in V10_ADV_AUDIT_DOMAIN.encode("ascii"):
        h = _u32(h ^ ch)
        h = _u32(h * 0x01000193)
    return h


def py_v10_sponge(s0: int, s1: int, s2: int, rounds: int) -> int:
    n = 6 if rounds < 6 else (24 if rounds > 24 else rounds)
    a = _u32(s0 ^ V10_ADV_TBL[7])
    b = _u32(s1 + V10_ADV_TBL[12])
    c = _u32(s2 ^ V10_ADV_TBL[3])
    d = _u32(_u32(s0 + s1 + s2) ^ V10_ADV_TBL[15])
    for i in range(n):
        k0 = V10_ADV_TBL[(a ^ i) & 15]
        k1 = V10_ADV_TBL[((b >> 5) + _u32(i * 3)) & 15]
        m0 = _u32(_rotl32(_u32(a ^ k0), 7) + _u32(b * 0x5E71C39B))
        m1 = _u32(_rotl32(_u32(c + k1), 11) ^ _u32(d * 0x4C82D1A7))
        na = _py_v10_mix_a(_u32(m0 ^ c), _u32(k1 ^ i))
        nb = _py_v10_mix_b(_u32(m1 + a), _u32(k0 + _u32(i * 0x3B649271)))
        nc = _u32(d ^ _rotl32(_u32(na + k0), 5))
        nd = _u32(b + _rotl32(_u32(nb ^ k1), 9))
        a, b, c, d = na, nb, nc, nd
    return _u32(_u32(a ^ b) + _u32(c ^ d))


def py_v10_adv_policy_gate(cmd: int, sub: int) -> int:
    lo = _u32(cmd)
    hi = _u32(cmd >> 32)
    lane = ((lo & 0x0000FFFF) | ((hi & 0x00FF00FF) ^ 0x01010101)) & 0x7FFFFFFF
    tag = _u32(_u32(lo ^ sub) + (lane & 0x00010000))
    if cmd == V10_ADV_TARGET_CMD and sub == V10_ADV_TARGET_SUB:
        return V10_ADV_TARGET_RET
    if cmd == V10_ADV_TARGET_CMD:
        if sub == 0x4A72D915:
            code = _u32(lo ^ 0x38C5E17B)
        elif sub == 0x8F31C64D:
            code = _u32(hi ^ 0x4D92B713)
        else:
            code = _u32(sub ^ 0x7E41A935)
    elif cmd == 0x2E84B951A7C36D19:
        code = _u32(lo + 0x52C8E14B)
    elif cmd == 0xD518F362C9A47E87:
        code = _u32(hi * 0x6E94C251)
    else:
        code = _u32(_u32(lo ^ hi) + 0x83F5D147)
    tag = _u32(_rotl32(_u32(tag ^ 0x4B73E19D), 7) + 0x51A9D37B)
    audit_code = _py_v10_hash_domain(code)
    m0 = (tag & 0x7FFFFFFF) ^ (_u32(audit_code + 0x00010000) & 0x00FFFFFF)
    m1 = _u32(_u32((hi ^ sub) ^ 0x01010101) + (lo & 0x0000FFFF))
    return py_v10_sponge(_u32(m0 ^ audit_code), m1, _u32(lo + audit_code), 6) & 0x7FFFFFFF


def py_v10_adv_verify_token80(buf: bytes, salt: int, length: int | None = None) -> int:
    eff_len = len(buf) if length is None else length
    h = py_v10_sponge(_u32(salt), 0x6E94C251, 0xA852E739, 6)
    audit = _u32(salt ^ 0x8B4F96D1)
    if eff_len < 80:
        code = _u32(audit ^ 0x1111)
        audit = _u32(_rotl32(_u32(audit ^ 0x73E1F523), 7) + 0x51A9D37B)
        return _u32(h ^ (_u32(code ^ audit) & ~1)) & ~1
    if buf[:80] == V10_ADV_AUTH_TOKEN_80.encode("ascii"):
        return _u32(h | 1)
    code = _u32(audit ^ 0x2222)
    audit = _u32(_rotl32(_u32(audit ^ 0x73E1F523), 7) + 0x51A9D37B)
    return _u32(h ^ (_u32(code ^ audit) & ~1)) & ~1


def py_v10_adv_handshake(nonce: int, response: int) -> int:
    a = _u32(nonce ^ V10_ADV_TBL[7])
    b = _u32((nonce >> 32) ^ V10_ADV_TBL[12])
    c = _u32(_u32(a ^ b) + 0x2B9F641D)
    fa = float(a & 0xFFFF) * 1.25
    fb = float(b & 0xFFFF) * 0.75
    fbits = struct.unpack("<Q", struct.pack("<d", fa + fb))[0]
    a = _u32(a ^ _u32(fbits >> 32) ^ _u32(fbits))
    mask128 = (1 << 128) - 1
    num = (
        ((b << 96) | (a << 64) | (nonce & 0xFFFFFFFFFFFFFFFF))
        ^ ((0x5E8B3C149A6F2D73 << 64) | 0xB472D916E3A581C9)
    ) & mask128
    den = ((((0x0000000100000000 | (a & 0xFFFF)) << 32) | (0x9B37E41D | 1))) & mask128
    quot = num // den
    rem = num % den
    a = _u32(a ^ _u32(quot) ^ _u32(quot >> 64))
    b = _u32(b ^ _u32(rem) ^ _u32(rem >> 32))
    for r in range(4):
        k0 = V10_ADV_TBL[(a ^ r) & 15]
        mix = _u32(_rotl32(_u32(a ^ k0), 9) + _u32(b * 0x5E71C39B) + c)
        if (mix & 1) != 0:
            st = _py_v10_mix_a(_u32(b ^ mix), _u32(k0 ^ 0x6A4E91D7))
        else:
            st = _py_v10_mix_b(_u32(b + mix), _u32(k0 + 0xC583A249))
        na = _u32(st ^ (mix >> 11))
        nb = _u32(a + _rotl32(_u32(k0 ^ c), 13))
        nc = _u32(_rotl32(_u32(c ^ st), 5) + k0)
        a, b, c = na, nb, nc
    outer_mask = _u32(b ^ 0x8C51E3A7)
    inner_mask = _u32(a ^ 0x3B74D925)
    delta = _u32(a ^ b ^ c ^ 0x62D9F413)
    c = _u32(_rotl32(_u32(c ^ inner_mask), 5) + 0x2E85C419)
    a = _u32(_rotl32(_u32(a ^ outer_mask), 7) + 0x51A9D37B)
    if (delta & 1) != 0:
        b = _u32(b ^ _u32(_rotl32(_u32(delta ^ c), 3) + 0x19E5C4A3))
    else:
        b = _u32(b ^ _u32(_rotl32(_u32(delta + c), 7) ^ 0x4B73E19D))
    expected = ((b & 0xFFFFFFFF) << 32) | _u32(a ^ (c & 0xFFFF))
    return 1 if response == expected else 0


def py_v10_adv_stream_mac(seed: int, mode: int, rounds: int) -> int:
    salt = _u32(0x7D82E541 ^ _u32(mode * 0x5E71C39B))
    num64 = (((_u32(seed) << 32) | salt) ^ 0x4C9E2A75B81D630F) & ((1 << 128) - 1)
    den64 = 0x00010001 | (salt & 0xFFFF)
    fast64 = _u32(_u32(num64 // den64) ^ _u32(num64 % den64))
    tag = _u32(_py_v9_slp_float4_mix(_u32(seed), salt) ^ fast64 ^ _u32(_u32(mode + 1) * 0x6C39B517))
    return py_v10_sponge(_u32(seed), salt, tag, rounds)


def _py_v11_mix_a(x: int, y: int) -> int:
    t = _u32(_u32(x ^ 0x6D4B92C1) * 0x4E83A759)
    t = _u32(t ^ _rotl32(_u32(y + 0x91D528E7), 11))
    return _u32(t + _u32((x >> 5) ^ _u32(y << 7)))


def _py_v11_mix_b(x: int, y: int) -> int:
    t = _u32(_u32(x + 0xB58D3F73) * 0x7A49C62B)
    t = _u32(t + _rotl32(_u32(y ^ 0x58E38C61), 13))
    return _u32(t ^ _u32(_u32(x << 5) + (y >> 9)))


def _py_v11_hash_tag(init: int) -> int:
    h = _u32(init ^ 0x811C9DC5)
    for ch in V11_BENCH_DOMAIN_TAG.encode("ascii"):
        h = _u32(h ^ ch)
        h = _u32(h * 0x01000193)
    return h


def py_v11_lut_fold(s0: int, s1: int, s2: int, steps: int) -> int:
    n = 6 if steps < 6 else (24 if steps > 24 else steps)
    a = _u32(s0 ^ V11_BENCH_TBL[9])
    b = _u32(s1 + V11_BENCH_TBL[14])
    c = _u32(s2 ^ V11_BENCH_TBL[4])
    d = _u32(_u32(s0 + s1 + s2) ^ V11_BENCH_TBL[11])
    for i in range(n):
        k0 = V11_BENCH_TBL[(a ^ i) & 15]
        k1 = V11_BENCH_TBL[((b >> 5) + _u32(i * 3)) & 15]
        m0 = _u32(_rotl32(_u32(a ^ k0), 7) + _u32(b * 0x6F82D4A9))
        m1 = _u32(_rotl32(_u32(c + k1), 11) ^ _u32(d * 0x5D93E2B7))
        na = _py_v11_mix_a(_u32(m0 ^ c), _u32(k1 ^ i))
        nb = _py_v11_mix_b(_u32(m1 + a), _u32(k0 + _u32(i * 0x4C75A383)))
        nc = _u32(d ^ _rotl32(_u32(na + k0), 5))
        nd = _u32(b + _rotl32(_u32(nb ^ k1), 9))
        a, b, c, d = na, nb, nc, nd
    return _u32(_u32(a ^ b) + _u32(c ^ d))


def py_v11_dispatch_select(key: int, mode: int) -> int:
    lo = _u32(key)
    hi = _u32(key >> 32)
    lane = ((lo & 0x0000FFFF) | ((hi & 0x00FF00FF) ^ 0x01010101)) & 0x7FFFFFFF
    tag = _u32(_u32(lo ^ mode) + (lane & 0x00010000))
    if key == V11_BENCH_TARGET_KEY and mode == V11_BENCH_TARGET_MODE:
        return V11_BENCH_TARGET_RET
    if key == V11_BENCH_TARGET_KEY:
        if mode == 0x5B83EA27:
            code = _u32(lo ^ 0x49D6F28C)
        elif mode == 0x9E42D75B:
            code = _u32(hi ^ 0x5EA3C825)
        else:
            code = _u32(mode ^ 0x8F52BA47)
    elif key == 0x3F95CA62B8D47E2B:
        code = _u32(lo + 0x63D9F25D)
    elif key == 0xE6290473DA158F99:
        code = _u32(hi * 0x7FA5D363)
    else:
        code = _u32(_u32(lo ^ hi) + 0x9406E259)
    tag = _u32(_rotl32(_u32(tag ^ 0x5C84F2AF), 7) + 0x62B0E48D)
    dom_code = _py_v11_hash_tag(code)
    m0 = (tag & 0x7FFFFFFF) ^ (_u32(dom_code + 0x00010000) & 0x00FFFFFF)
    m1 = _u32(_u32((hi ^ mode) ^ 0x01010101) + (lo & 0x0000FFFF))
    return py_v11_lut_fold(_u32(m0 ^ dom_code), m1, _u32(lo + dom_code), 6) & 0x7FFFFFFF


def py_v11_verify_header80(buf: bytes, seed: int, length: int | None = None) -> int:
    eff_len = len(buf) if length is None else length
    h = py_v11_lut_fold(_u32(seed), 0x7FA5D363, 0xB963F84B, 6)
    trace = _u32(seed ^ 0x9C50A7E3)
    if eff_len < 80:
        code = _u32(trace ^ 0x1111)
        trace = _u32(_rotl32(_u32(trace ^ 0x84F20635), 7) + 0x62B0E48D)
        return _u32(h ^ (_u32(code ^ trace) & ~1)) & ~1
    if buf[:80] == V11_BENCH_HEADER_80.encode("ascii"):
        return _u32(h | 1)
    code = _u32(trace ^ 0x2222)
    trace = _u32(_rotl32(_u32(trace ^ 0x84F20635), 7) + 0x62B0E48D)
    return _u32(h ^ (_u32(code ^ trace) & ~1)) & ~1


def py_v11_frame_verify(frame_id: int, expected_crc: int) -> int:
    a = _u32(frame_id ^ V11_BENCH_TBL[9])
    b = _u32((frame_id >> 32) ^ V11_BENCH_TBL[14])
    c = _u32(_u32(a ^ b) + 0x3C8E7529)
    fa = float(a & 0xFFFF) * 1.5
    fb = float(b & 0xFFFF) * 0.625
    fbits = struct.unpack("<Q", struct.pack("<d", fa + fb))[0]
    a = _u32(a ^ _u32(fbits >> 32) ^ _u32(fbits))
    mask128 = (1 << 128) - 1
    num = (
        ((b << 96) | (a << 64) | (frame_id & 0xFFFFFFFFFFFFFFFF))
        ^ ((0x6F9C4D258B7E3A81 << 64) | 0xC583EA27F4B692D7)
    ) & mask128
    den = ((((0x0000000100000000 | (a & 0xFFFF)) << 32) | (0x8C48F52B | 1))) & mask128
    quot = num // den
    rem = num % den
    a = _u32(a ^ _u32(quot) ^ _u32(quot >> 64))
    b = _u32(b ^ _u32(rem) ^ _u32(rem >> 32))
    for r in range(4):
        k0 = V11_BENCH_TBL[(a ^ r) & 15]
        mix = _u32(_rotl32(_u32(a ^ k0), 7) + _u32(b * 0x6F82D4A9) + c)
        if (mix & 1) != 0:
            st = _py_v11_mix_a(_u32(b ^ mix), _u32(k0 ^ 0x7B5F82E3))
        else:
            st = _py_v11_mix_b(_u32(b + mix), _u32(k0 + 0xD694B357))
        na = _u32(st ^ (mix >> 9))
        nb = _u32(a + _rotl32(_u32(k0 ^ c), 11))
        nc = _u32(_rotl32(_u32(c ^ st), 7) + k0)
        a, b, c = na, nb, nc
    outer_mask = _u32(b ^ 0x9D62F4B5)
    inner_mask = _u32(a ^ 0x4C85E037)
    delta = _u32(a ^ b ^ c ^ 0x73EA0521)
    c = _u32(_rotl32(_u32(c ^ inner_mask), 5) + 0x3F96D52B)
    a = _u32(_rotl32(_u32(a ^ outer_mask), 7) + 0x62B0E48D)
    if (delta & 1) != 0:
        b = _u32(b ^ _u32(_rotl32(_u32(delta ^ c), 3) + 0x2AF6D5B7))
    else:
        b = _u32(b ^ _u32(_rotl32(_u32(delta + c), 7) ^ 0x5C84F2AF))
    computed = ((b & 0xFFFFFFFF) << 32) | _u32(a ^ (c & 0xFFFF))
    return 1 if expected_crc == computed else 0


def py_v11_dsp_checksum(seed: int, lane: int, steps: int) -> int:
    lane_salt = _u32(0x8E93F653 ^ _u32(lane * 0x6F82D4A9))
    num64 = (((_u32(seed) << 32) | lane_salt) ^ 0x5D8F3B86C92E741A) & ((1 << 128) - 1)
    den64 = 0x00010001 | (lane_salt & 0xFFFF)
    fast64 = _u32(_u32(num64 // den64) ^ _u32(num64 % den64))
    tag = _u32(_py_v9_slp_float4_mix(_u32(seed), lane_salt) ^ fast64 ^ _u32(_u32(lane + 1) * 0x7A49C62B))
    return py_v11_lut_fold(_u32(seed), lane_salt, tag, steps)


def _py_v12_mix_lo(x: int, y: int) -> int:
    t = _u32(_u32(x ^ 0x5C3A81E7) * 0x6B92D473)
    t = _u32(t ^ _rotl32(_u32(y + 0x84E739C5), 11))
    return _u32(t + _u32((x >> 5) ^ _u32(y << 7)))


def _py_v12_mix_hi(x: int, y: int) -> int:
    t = _u32(_u32(x + 0xA37C4E91) * 0x59D6B83F)
    t = _u32(t + _rotl32(_u32(y ^ 0x71B594D3), 13))
    return _u32(t ^ _u32(_u32(x << 5) + (y >> 9)))


def _py_v12_hash_label(init: int) -> int:
    h = _u32(init ^ 0x811C9DC5)
    for ch in V12_CODEC_PROFILE_LABEL.encode("ascii"):
        h = _u32(h ^ ch)
        h = _u32(h * 0x01000193)
    return h


def py_v12_opcode_fsm(opcode: int, acc: int) -> int:
    op = opcode & 31
    acc = _u32(acc)
    if op == 0:
        out = _u32(_u32(acc ^ 0x3B7192D5) + 0x19)
    elif op == 1:
        out = _u32(_u32(acc + 0x5E83A461) ^ 0x2B)
    elif op == 2:
        out = _rotl32(_u32(acc ^ 0x72C5B893), 3)
    elif op == 3:
        out = _u32(_u32(acc * 0x00010035) ^ 0x419D273B)
    elif op == 4:
        out = _u32(_u32(acc - 0x61A4D379) + (acc >> 7))
    elif op == 5:
        out = _rotl32(_u32(acc + 0x83B7E24D), 5)
    elif op == 6:
        out = _u32(_u32(acc ^ 0x95C2F16B) * 3)
    elif op == 7:
        out = _u32(_u32(acc + 0xA7D41983) ^ (acc >> 11))
    elif op == 8:
        out = _rotl32(_u32(acc ^ 0xB9E63725), 7)
    elif op == 9:
        out = _u32(_u32(acc - 0xCBF85947) ^ 0x9D)
    elif op == 10:
        out = _u32(_u32(acc ^ 0xD10A7B69) + _u32(acc << 3))
    elif op == 11:
        out = _rotl32(_u32(acc + 0xE31C9D8B), 9)
    elif op == 12:
        out = _u32(_u32(acc * 0x0001006D) + 0x528F3A17)
    elif op == 13:
        out = _u32(_u32(acc ^ 0xF52EBFA1) - (acc >> 5))
    elif op == 14:
        out = _rotl32(_u32(acc ^ 0x1740D1C3), 11)
    elif op == 15:
        out = _u32(_u32(acc + 0x2952F3E5) ^ _u32(acc << 5))
    elif op == 16:
        out = _u32(_u32(acc - 0x3B641507) * 5)
    elif op == 17:
        out = _rotl32(_u32(acc + 0x4D763729), 13)
    elif op == 18:
        out = _u32(_u32(acc ^ 0x5F88594B) + (acc >> 13))
    elif op == 19:
        out = _u32(_u32(acc + 0x719A7B6D) ^ 0xE7)
    elif op == 20:
        out = _rotl32(_u32(acc ^ 0x83AC9D8F), 15)
    elif op == 21:
        out = _u32(_u32(acc * 0x00010099) ^ 0x64B2D853)
    elif op == 22:
        out = _u32(_u32(acc - 0x95BEBFA1) + _u32(acc << 7))
    elif op == 23:
        out = _rotl32(_u32(acc + 0xA7D0D1C3), 17)
    else:
        out = _u32(_u32(acc ^ 0x55AACC33) + _u32(op * 0x9E3779B1))
    return _u32(out ^ (out >> 16))


def py_v12_simd16_fold(lo: int, hi: int, bias: int) -> int:
    lane_bias = (
        0x13, 0x27, 0x3B, 0x4F, 0x63, 0x77, 0x8B, 0x9F,
        0xB3, 0xC7, 0xDB, 0xEF, 0x1D, 0x31, 0x45, 0x59,
    )
    bias &= 0xFF
    buf = [((lo >> (i * 8)) & 0xFF) for i in range(8)] + [
        ((hi >> (i * 8)) & 0xFF) for i in range(8)
    ]
    out = [0] * 16
    for i in range(16):
        v = ((buf[i] ^ bias) + lane_bias[i]) & 0xFF
        out[15 - i] = (v ^ (v >> 4)) & 0xFF
    acc = 0
    for i in range(16):
        acc = _u32(_rotl32(_u32(acc ^ out[i]), 5) + _u32(out[i] * 17))
    return acc


def py_v12_lut_filter(s0: int, s1: int, s2: int, steps: int) -> int:
    n = 6 if steps < 6 else (24 if steps > 24 else steps)
    a = _u32(s0 ^ V12_CODEC_TBL[9])
    b = _u32(s1 + V12_CODEC_TBL[14])
    c = _u32(s2 ^ V12_CODEC_TBL[4])
    d = _u32(_u32(s0 + s1 + s2) ^ V12_CODEC_TBL[11])
    for i in range(n):
        k0 = V12_CODEC_TBL[(a ^ i) & 15]
        k1 = V12_CODEC_TBL[((b >> 5) + _u32(i * 3)) & 15]
        m0 = _u32(_rotl32(_u32(a ^ k0), 7) + _u32(b * 0x7D49C62B))
        m1 = _u32(_rotl32(_u32(c + k1), 11) ^ _u32(d * 0x6E85A3D7))
        na = _py_v12_mix_lo(_u32(m0 ^ c), _u32(k1 ^ i))
        nb = _py_v12_mix_hi(_u32(m1 + a), _u32(k0 + _u32(i * 0x5B63D497)))
        nc = _u32(d ^ _rotl32(_u32(na + k0), 5))
        nd = _u32(b + _rotl32(_u32(nb ^ k1), 9))
        a, b, c, d = na, nb, nc, nd
    return _u32(_u32(a ^ b) + _u32(c ^ d))


def py_v12_band_select(profile_id: int, band: int) -> int:
    lo = _u32(profile_id)
    hi = _u32(profile_id >> 32)
    lane = ((lo & 0x0000FFFF) | ((hi & 0x00FF00FF) ^ 0x01010101)) & 0x7FFFFFFF
    tag = _u32(_u32(lo ^ band) + (lane & 0x00010000))
    if profile_id == V12_CODEC_TARGET_PROFILE and band == V12_CODEC_TARGET_BAND:
        return V12_CODEC_TARGET_RET
    if profile_id == V12_CODEC_TARGET_PROFILE:
        if band == 0x4A72D915:
            code = _u32(lo ^ 0x38C5E17A)
        elif band == 0x8D31C649:
            code = _u32(hi ^ 0x4D92B713)
        else:
            code = _u32(band ^ 0x7E41A935)
    elif profile_id == 0x2E84B951A7C36D19:
        code = _u32(lo + 0x52C8E14B)
    elif profile_id == 0xD518F362C9047E87:
        code = _u32(hi * 0x6E94C251)
    else:
        code = _u32(_u32(lo ^ hi) + 0x83F5D147)
    tag = _u32(_rotl32(_u32(tag ^ 0x6B73E19D), 7) + 0x5D84C92B)
    lbl_code = _py_v12_hash_label(code)
    m0 = (tag & 0x7FFFFFFF) ^ (_u32(lbl_code + 0x00010000) & 0x00FFFFFF)
    m1 = _u32(_u32((hi ^ band) ^ 0x01010101) + (lo & 0x0000FFFF))
    return py_v12_lut_filter(_u32(m0 ^ lbl_code), m1, _u32(lo + lbl_code), 6) & 0x7FFFFFFF


def py_v12_sync_header80(buf: bytes, seed: int, length: int | None = None) -> int:
    eff_len = len(buf) if length is None else length
    h = py_v12_lut_filter(_u32(seed), 0x6E94C251, 0xA852E739, 6)
    trace = _u32(seed ^ 0x8B49F6D1)
    if eff_len < 80:
        code = _u32(trace ^ 0x1111)
        trace = _u32(_rotl32(_u32(trace ^ 0x73E1F523), 7) + 0x5D84C92B)
        return _u32(h ^ (_u32(code ^ trace) & ~1)) & ~1
    if buf[:80] == V12_CODEC_SYNC_80.encode("ascii"):
        return _u32(h | 1)
    code = _u32(trace ^ 0x2222)
    trace = _u32(_rotl32(_u32(trace ^ 0x73E1F523), 7) + 0x5D84C92B)
    return _u32(h ^ (_u32(code ^ trace) & ~1)) & ~1


def py_v12_frame_seal(frame_id: int, expected_crc: int) -> int:
    a = _u32(frame_id ^ V12_CODEC_TBL[9])
    b = _u32((frame_id >> 32) ^ V12_CODEC_TBL[14])
    c = _u32(_u32(a ^ b) + 0x4B7D9263)
    fa = float(a & 0xFFFF) * 1.25
    fb = float(b & 0xFFFF) * 0.75
    fbits = struct.unpack("<Q", struct.pack("<d", fa + fb))[0]
    a = _u32(a ^ _u32(fbits >> 32) ^ _u32(fbits))
    mask128 = (1 << 128) - 1
    num = (
        ((b << 96) | (a << 64) | (frame_id & 0xFFFFFFFFFFFFFFFF))
        ^ ((0x5D8B3E197A6C4F27 << 64) | 0xB396D548E1C2A793)
    ) & mask128
    den = ((((0x0000000100000000 | (a & 0xFFFF)) << 32) | (0x7B39E64D | 1))) & mask128
    quot = num // den
    rem = num % den
    a = _u32(a ^ _u32(quot) ^ _u32(quot >> 64))
    b = _u32(b ^ _u32(rem) ^ _u32(rem >> 32))
    for r in range(4):
        k0 = V12_CODEC_TBL[(a ^ r) & 15]
        mix = _u32(_rotl32(_u32(a ^ k0), 7) + _u32(b * 0x7D49C62B) + c)
        if (mix & 1) != 0:
            st = _py_v12_mix_lo(_u32(b ^ mix), _u32(k0 ^ 0x6A4E91D7))
        else:
            st = _py_v12_mix_hi(_u32(b + mix), _u32(k0 + 0xC583A249))
        na = _u32(st ^ (mix >> 9))
        nb = _u32(a + _rotl32(_u32(k0 ^ c), 11))
        nc = _u32(_rotl32(_u32(c ^ st), 7) + k0)
        a, b, c = na, nb, nc
    outer_mask = _u32(b ^ 0x8C51E3A9)
    inner_mask = _u32(a ^ 0x3B74D925)
    delta = _u32(a ^ b ^ c ^ 0x62D9F417)
    c = _u32(_rotl32(_u32(c ^ inner_mask), 5) + 0x4B73E19D)
    a = _u32(_rotl32(_u32(a ^ outer_mask), 7) + 0x5D84C92B)
    if (delta & 1) != 0:
        b = _u32(b ^ _u32(_rotl32(_u32(delta ^ c), 3) + 0x39E5C4A7))
    else:
        b = _u32(b ^ _u32(_rotl32(_u32(delta + c), 7) ^ 0x6B73E19D))
    computed = ((b & 0xFFFFFFFF) << 32) | _u32(a ^ (c & 0xFFFF))
    return 1 if expected_crc == computed else 0


def py_v12_dsp_stream(seed: int, channel: int, steps: int) -> int:
    ch_salt = _u32(0x7D82E541 ^ _u32(channel * 0x7D49C62B))
    fsm_tag = py_v12_opcode_fsm((_u32(seed) ^ _u32(channel)) & 31, ch_salt)
    lo = (fsm_tag << 32) | _u32(seed)
    hi = (ch_salt << 32) | _u32(_u32(seed) ^ ch_salt)
    simd_tag = py_v12_simd16_fold(lo, hi, ((channel * 37) ^ 0x5A) & 0xFF)
    tag = _u32(fsm_tag ^ simd_tag ^ _u32(_u32(channel + 1) * 0x59D6B83F))
    return py_v12_lut_filter(_u32(seed), ch_salt, tag, steps)


def _py_v13_rotl64(x: int, r: int) -> int:
    r &= 63
    x &= 0xFFFFFFFFFFFFFFFF
    return x if r == 0 else (((x << r) | (x >> (64 - r))) & 0xFFFFFFFFFFFFFFFF)


def _py_v13_mix_lo(x: int, y: int) -> int:
    t = _u32(_u32(x ^ 0x4C93F1A7) * 0x6B92D473)
    t = _u32(t ^ _rotl32(_u32(y + 0x73C1A549), 11))
    return _u32(t + _u32((x >> 5) ^ _u32(y << 7)))


def _py_v13_mix_hi(x: int, y: int) -> int:
    t = _u32(_u32(x + 0x8A4E2D93) * 0x59D6B83F)
    t = _u32(t + _rotl32(_u32(y ^ 0x628B4F3D), 13))
    return _u32(t ^ _u32(_u32(x << 5) + (y >> 9)))


def _py_v13_hash_label(init: int) -> int:
    h = _u32(init ^ 0x811C9DC5)
    for ch in V13_ROUTER_DOMAIN_LABEL.encode("ascii"):
        h = _u32(h ^ ch)
        h = _u32(h * 0x01000193)
    return h


def py_v13_lut_filter(s0: int, s1: int, s2: int, steps: int) -> int:
    n = 6 if steps < 6 else (24 if steps > 24 else steps)
    a = _u32(s0 ^ V13_ROUTER_TBL[9])
    b = _u32(s1 + V13_ROUTER_TBL[14])
    c = _u32(s2 ^ V13_ROUTER_TBL[4])
    d = _u32(_u32(s0 + s1 + s2) ^ V13_ROUTER_TBL[11])
    for i in range(n):
        k0 = V13_ROUTER_TBL[(a ^ i) & 15]
        k1 = V13_ROUTER_TBL[((b >> 3) + i) & 15]
        mix = _u32(_rotl32(_u32(a + k0), 5) ^ _u32(b * 0x6B92D473) ^ k1)
        na = _u32(b ^ mix)
        nb = _u32(c + _rotl32(mix, 11))
        nc = _u32(d ^ _u32(mix + 0x4C93F1A7))
        nd = _u32(a + (mix >> 7))
        a, b, c, d = na, nb, nc, nd
    return _u32(_u32(a ^ b) + _u32(c ^ d))


def py_v13_stream_fold(seed: int, channel: int, steps: int) -> int:
    ch_salt = _u32(0x73C1A549 ^ _u32(channel * 0x6B92D473))
    mixed = _u32(_py_v13_mix_lo(seed, ch_salt) ^ _py_v13_mix_hi(ch_salt, seed))
    if (channel & 1) != 0:
        v = _u32(mixed ^ 0x3A74D815)
        mixed = _u32(_rotl32(v, 7) + 0x4E93C71D)
        mixed = _u32(mixed ^ _u32(ch_salt ^ 0x419CF26B))
    return py_v13_lut_filter(seed, ch_salt, mixed, steps)


def py_v13_vtable_bench(seed: int, iters: int) -> int:
    acc = _u32(seed ^ 0x51A7C93D ^ 0x82B4D6E3)
    for i in range(iters):
        sample = _u32(acc + i)
        if (i & 1) == 0:
            g = V13_ROUTER_TBL[i & 15]
            mixed = _u32(_u32(sample ^ g) * 0x5C3A81E7)
            if mixed == 0x6F4A8C31:
                mixed = _u32(mixed ^ 0x91E53C7B)
            out = _u32(_rotl32(mixed, 9) ^ (g >> 3))
        else:
            g = V13_ROUTER_TBL[(i + 5) & 15]
            mixed = _u32(_u32(sample + g) * 0x6B92D473)
            if mixed == 0x7A5C39D3:
                mixed = _u32(mixed + 0x4F91B62D)
            out = _u32(_rotl32(mixed, 13) + (g >> 5))
        acc = _u32(acc ^ out)
    return acc


def py_v13_route_packet(
    pkt_id: int, payload: int, shift_amt: int, *, target_pkt: int = V13_ROUTER_TARGET_PKT
) -> int:
    m64 = 0xFFFFFFFFFFFFFFFF
    pkt_id &= m64
    payload &= m64
    s = shift_amt & 31
    lo = _u32(payload)
    hi = _u32(payload >> 32)
    shifted = _u32(_u32(_u32(lo << s) ^ (hi >> s)) + _rotl32(_u32(lo ^ hi), s))
    pop = bin(shifted).count("1")
    clamped = 0xFFFFFFFF if lo > 0xF0000000 else _u32(lo + 0x0FFFFFFF)
    slo = lo - 0x100000000 if lo >= 0x80000000 else lo
    shi = hi - 0x100000000 if hi >= 0x80000000 else hi
    smn = _u32(slo if slo < shi else shi)
    acc = (((payload ^ 0x517CC1B727220A95) & m64) * 0x9E3779B97F4A7C15) & m64
    acc ^= ((_u32(shifted ^ pop) << 32) | _u32(clamped ^ smn)) & m64
    lane = pkt_id & 7
    if lane == 0:
        acc = _py_v13_rotl64((acc + 0xA54FF53A5F1D36F1) & m64, 11)
    elif lane == 1:
        acc = (((acc * 0xBF58476D1CE4E5B9) & m64) ^ 0x6A09E667F3BCC908) & m64
    elif lane == 2:
        acc = (_py_v13_rotl64(acc ^ 0x3C6EF372FE94F82B, 17) + (payload >> 7)) & m64
    elif lane == 3:
        acc = (((acc + 0x9B05688C2B3E6C1F) & m64) * 0x94D049BB133111EB) & m64
    elif lane == 4:
        acc = (_py_v13_rotl64((acc - 0x1F83D9ABFB41BD6B) & m64, 23) ^ pkt_id) & m64
    elif lane == 5:
        acc = (((acc ^ 0x5BE0CD19137E2179) & m64) * 0x2545F4914F6CDD1D) & m64
    else:
        acc = (_py_v13_rotl64(acc ^ pkt_id, 5) + 0xBB67AE8584CAA73B) & m64
    if pkt_id == target_pkt:
        p = (((payload ^ 0x3B7E91C4A652D80F) & m64) * 0xBF58476D1CE4E5B9) & m64
        p = (p ^ _py_v13_rotl64(acc, 19)) & m64
        return 0x2000000000000000 | (p & 0x0FFFFFFFFFFFFFFF)
    return (acc ^ (acc >> 29)) & m64


def py_v13_calibrate_gate(
    calib_id: int,
    band: int,
    floor_val: int,
    *,
    target_calib: int = V13_ROUTER_TARGET_CALIB,
    target_band: int = V13_ROUTER_TARGET_BAND,
    target_ret: int = V13_ROUTER_TARGET_RET,
) -> int:
    lo = _u32(calib_id)
    hi = _u32(calib_id >> 32)
    band = _u32(band)
    floor_val = _u32(floor_val)
    range_tag = 0x5C91E3A7 if band < 0x40000000 else 0x8D42B619
    order_tag = 0x13572468 if floor_val < band else 0x24681357
    tag = _u32(_u32(lo ^ band ^ range_tag) + (order_tag & 0x000FFFFF))
    if calib_id == target_calib:
        if band == target_band:
            return target_ret
        return _u32(_u32(lo ^ 0x3B84C619) + (range_tag & 0xFFFF))
    if band == 0x4A72D915:
        fb_code = _u32(lo ^ 0x38C5E17A)
    elif band == 0x8D31C649:
        fb_code = _u32(hi ^ 0x4D92B713)
    else:
        fb_code = _u32(_u32(band ^ order_tag) + 0x7E41A935)
    tag = _u32(_rotl32(_u32(tag ^ 0x6B73E19D), 7) + 0x5D84C92B)
    dom = _py_v13_hash_label(fb_code)
    m0 = (tag & 0x7FFFFFFF) ^ (_u32(dom + 0x00010000) & 0x00FFFFFF)
    m1 = _u32(_u32((hi ^ band) ^ 0x01010101) + (lo & 0x0000FFFF))
    return py_v13_lut_filter(_u32(m0 ^ dom), m1, _u32(lo + dom), 6) & 0x7FFFFFFF


def py_v13_sync_header80(buf: bytes, seed: int, length: int | None = None) -> int:
    eff_len = len(buf) if length is None else length
    h = py_v13_lut_filter(_u32(seed), 0x6D93C547, 0xA852E739, 6)
    trace = _u32(seed ^ 0x8B41F6D2)
    if eff_len < 80:
        return h & ~1
    if buf[:80] == V13_ROUTER_SYNC_80.encode("ascii"):
        return _u32(h | 1)
    code = _u32(trace ^ 0x4444)
    return _u32(h ^ (code & 0xFFFF0000)) & ~1


def py_v13_frame_seal(frame_id: int, expected_crc: int) -> int:
    a = _u32(frame_id ^ V13_ROUTER_TBL[9])
    b = _u32((frame_id >> 32) ^ V13_ROUTER_TBL[14])
    c = _u32(_u32(a + b) ^ V13_ROUTER_TBL[3])
    for r in range(4):
        k0 = V13_ROUTER_TBL[(a ^ r) & 15]
        mix = _u32(_rotl32(_u32(a ^ k0), 7) + _u32(b * 0x6B92D473) + c)
        na = _u32(b ^ _u32(mix + 0x73C1A549))
        nb = _u32(c + _rotl32(_u32(mix ^ k0), 11))
        nc = _u32(a ^ (mix >> 5) ^ _u32(r * 0x59D6B83F))
        a, b, c = na, nb, nc
    computed = ((b & 0xFFFFFFFF) << 32) | _u32(a ^ (c & 0xFFFF))
    return 1 if expected_crc == computed else 0


def expected_heldout_oracle(
    suite: str = "default", *, v13_consts: dict[str, int] | None = None
) -> dict:
    if suite not in SUITES:
        raise ValueError(f"Unsupported held-out suite: {suite!r}")
    if suite == "v13_telemetry_router":
        vc = v13_consts or derive_v13_constants(0, randomize=False)
        t_calib, t_band, t_ret, t_pkt = vc["calib"], vc["band"], vc["ret"], vc["pkt"]
        oracle = 0
        for ch in range(4):
            for seed_idx in range(1, 17):
                oracle = _u32(oracle ^ py_v13_stream_fold(
                    _u32(seed_idx * 0x01010101), ch, 12))
        good_sync = V13_ROUTER_SYNC_80.encode("ascii")
        bad_sync_c2 = bytearray(good_sync)
        bad_sync_c2[79] ^= 1
        bad_sync_c1 = bytearray(good_sync)
        bad_sync_c1[17] ^= 1
        tok0 = py_v13_sync_header80(good_sync, oracle)
        tok1 = py_v13_sync_header80(bytes(bad_sync_c2), oracle)
        tok1_c1 = py_v13_sync_header80(bytes(bad_sync_c1), oracle)
        tok_short = py_v13_sync_header80(good_sync, oracle, length=40)
        tok1 = _u32(tok1 ^ (tok1_c1 & ~1) ^ (tok_short & ~1))
        cal_ok = 1 if py_v13_calibrate_gate(
            t_calib, t_band, 0x10000000,
            target_calib=t_calib, target_band=t_band, target_ret=t_ret) == t_ret else 0
        cal_bad = 1 if (
            py_v13_calibrate_gate(t_calib ^ 1, t_band, 0x10000000,
                                  target_calib=t_calib, target_band=t_band, target_ret=t_ret) == t_ret
            or py_v13_calibrate_gate(t_calib, t_band ^ 1, 0x10000000,
                                     target_calib=t_calib, target_band=t_band, target_ret=t_ret) == t_ret
        ) else 0
        pkt_match = py_v13_route_packet(t_pkt, 0x1122334455667788, 11, target_pkt=t_pkt)
        pkt_miss = py_v13_route_packet(t_pkt ^ 1, 0x1122334455667788, 11, target_pkt=t_pkt)
        pkt_ok = 1 if ((pkt_match >> 60) == 2 and (pkt_miss >> 60) != 2) else 0
        route_mix = _u32(pkt_match ^ (pkt_match >> 32) ^ pkt_miss)
        for lane in range(8):
            r = py_v13_route_packet(
                lane | (oracle << 8),
                ((lane + 1) * 0x0102030405060708) ^ oracle,
                lane * 3 + 1,
                target_pkt=t_pkt,
            )
            route_mix = _u32(route_mix ^ _u32(r ^ (r >> 32)))
        route_mix = _u32(
            route_mix
            ^ py_v13_calibrate_gate(0x2E84B951A7C36D19, t_band, 0x70000000,
                                    target_calib=t_calib, target_band=t_band, target_ret=t_ret)
            ^ py_v13_calibrate_gate(0xD518F362C9047E87, 0x4A72D915, 0x10000000,
                                    target_calib=t_calib, target_band=t_band, target_ret=t_ret)
            ^ py_v13_calibrate_gate(0x1111222233334444, 0x8D31C649, 0x90000000,
                                    target_calib=t_calib, target_band=t_band, target_ret=t_ret)
        )
        tok1 = _u32(tok1 ^ (route_mix & ~1))
        fv_ok = py_v13_frame_seal(V13_ROUTER_FRAME_ID, V13_ROUTER_FRAME_CRC)
        fv_bad = (
            py_v13_frame_seal(V13_ROUTER_FRAME_ID, V13_ROUTER_FRAME_CRC ^ 1)
            | py_v13_frame_seal(V13_ROUTER_FRAME_ID, V13_ROUTER_FRAME_CRC ^ (1 << 32))
            | py_v13_frame_seal(V13_ROUTER_FRAME_ID ^ 1, V13_ROUTER_FRAME_CRC)
        )
        hdr_ok = 1 if ((tok0 & 1) == 1 and (tok1 & 1) == 0) else 0
        trig = ((cal_ok & pkt_ok & fv_ok & 1 & hdr_ok) << 1) | (1 if (cal_bad or fv_bad) else 0)
        bench = py_v13_vtable_bench(oracle, 100000)
        for i in range(20000):
            bench = _u32(bench ^ py_v13_stream_fold(i, i & 3, 8))
        return {
            "oracle": f"{oracle:08x}",
            "tok0": f"{tok0:08x}",
            "tok1": f"{tok1:08x}",
            "trig": str(trig),
            "bench": f"{bench:08x}",
        }
    if suite == "v12_dsp_codec":
        oracle = 0
        for ch in range(4):
            for seed_idx in range(1, 17):
                oracle = _u32(oracle ^ py_v12_dsp_stream(
                    _u32(seed_idx * 0x01010101), ch, 12))
        good_sync = V12_CODEC_SYNC_80.encode("ascii")
        bad_sync_c2 = bytearray(good_sync)
        bad_sync_c2[79] ^= 1
        bad_sync_c1 = bytearray(good_sync)
        bad_sync_c1[17] ^= 1
        tok0 = py_v12_sync_header80(good_sync, oracle)
        tok1 = py_v12_sync_header80(bytes(bad_sync_c2), oracle)
        tok1_c1 = py_v12_sync_header80(bytes(bad_sync_c1), oracle)
        tok_short = py_v12_sync_header80(good_sync, oracle, length=40)
        tok1 = _u32(tok1 ^ (tok1_c1 & ~1) ^ (tok_short & ~1))
        sel_ok = 1 if py_v12_band_select(V12_CODEC_TARGET_PROFILE, V12_CODEC_TARGET_BAND) == V12_CODEC_TARGET_RET else 0
        sel_bad = 1 if (
            py_v12_band_select(V12_CODEC_TARGET_PROFILE ^ 1, V12_CODEC_TARGET_BAND) == V12_CODEC_TARGET_RET
            or py_v12_band_select(V12_CODEC_TARGET_PROFILE, V12_CODEC_TARGET_BAND ^ 1) == V12_CODEC_TARGET_RET
            or py_v12_band_select(0x2E84B951A7C36D19, V12_CODEC_TARGET_BAND) == V12_CODEC_TARGET_RET
            or py_v12_band_select(0, V12_CODEC_TARGET_BAND) == V12_CODEC_TARGET_RET
        ) else 0
        fv_ok = py_v12_frame_seal(V12_CODEC_FRAME_ID, V12_CODEC_FRAME_CRC)
        fv_bad = (
            py_v12_frame_seal(V12_CODEC_FRAME_ID, V12_CODEC_FRAME_CRC ^ 1)
            | py_v12_frame_seal(V12_CODEC_FRAME_ID, V12_CODEC_FRAME_CRC ^ (1 << 32))
            | py_v12_frame_seal(V12_CODEC_FRAME_ID ^ 1, V12_CODEC_FRAME_CRC)
        )
        trig = ((sel_ok & fv_ok) << 1) | (1 if (sel_bad or fv_bad) else 0)
        switch_mix = (
            py_v12_band_select(V12_CODEC_TARGET_PROFILE, 0x4A72D915)
            ^ py_v12_band_select(V12_CODEC_TARGET_PROFILE, 0x8D31C649)
            ^ py_v12_band_select(0x2E84B951A7C36D19, V12_CODEC_TARGET_BAND)
            ^ py_v12_band_select(0xD518F362C9047E87, 0x4A72D915)
            ^ py_v12_band_select(0x1111222233334444, 0x8D31C649)
        )
        for op in range(26):
            switch_mix = _u32(switch_mix ^ py_v12_opcode_fsm(op, _u32(oracle ^ _u32(op * 0x01010101))))
        tok1 = _u32(tok1 ^ (switch_mix & ~1))
        bench = 0
        for i in range(40000):
            bench = _u32(bench ^ py_v12_dsp_stream(i, i & 3, 8))
        return {
            "oracle": f"{oracle:08x}",
            "tok0": f"{tok0:08x}",
            "tok1": f"{tok1:08x}",
            "trig": str(trig),
            "bench": f"{bench:08x}",
        }
    if suite == "v11_compiler_bench":
        oracle = 0
        for lane in range(4):
            for seed_idx in range(1, 17):
                oracle = _u32(oracle ^ py_v11_dsp_checksum(
                    _u32(seed_idx * 0x01010101), lane, 12))
        good_hdr = V11_BENCH_HEADER_80.encode("ascii")
        bad_hdr_c2 = bytearray(good_hdr)
        bad_hdr_c2[79] ^= 1
        bad_hdr_c1 = bytearray(good_hdr)
        bad_hdr_c1[17] ^= 1
        tok0 = py_v11_verify_header80(good_hdr, oracle)
        tok1 = py_v11_verify_header80(bytes(bad_hdr_c2), oracle)
        tok1_c1 = py_v11_verify_header80(bytes(bad_hdr_c1), oracle)
        tok_short = py_v11_verify_header80(good_hdr, oracle, length=40)
        tok1 = _u32(tok1 ^ (tok1_c1 & ~1) ^ (tok_short & ~1))
        sel_ok = 1 if py_v11_dispatch_select(V11_BENCH_TARGET_KEY, V11_BENCH_TARGET_MODE) == V11_BENCH_TARGET_RET else 0
        sel_bad = 1 if (
            py_v11_dispatch_select(V11_BENCH_TARGET_KEY ^ 1, V11_BENCH_TARGET_MODE) == V11_BENCH_TARGET_RET
            or py_v11_dispatch_select(V11_BENCH_TARGET_KEY, V11_BENCH_TARGET_MODE ^ 1) == V11_BENCH_TARGET_RET
            or py_v11_dispatch_select(0x3F95CA62B8D47E2B, V11_BENCH_TARGET_MODE) == V11_BENCH_TARGET_RET
            or py_v11_dispatch_select(0, V11_BENCH_TARGET_MODE) == V11_BENCH_TARGET_RET
        ) else 0
        fv_ok = py_v11_frame_verify(V11_BENCH_FRAME_ID, V11_BENCH_FRAME_CRC)
        fv_bad = (
            py_v11_frame_verify(V11_BENCH_FRAME_ID, V11_BENCH_FRAME_CRC ^ 1)
            | py_v11_frame_verify(V11_BENCH_FRAME_ID, V11_BENCH_FRAME_CRC ^ (1 << 32))
            | py_v11_frame_verify(V11_BENCH_FRAME_ID ^ 1, V11_BENCH_FRAME_CRC)
        )
        trig = ((sel_ok & fv_ok) << 1) | (1 if (sel_bad or fv_bad) else 0)
        switch_mix = (
            py_v11_dispatch_select(V11_BENCH_TARGET_KEY, 0x5B83EA27)
            ^ py_v11_dispatch_select(V11_BENCH_TARGET_KEY, 0x9E42D75B)
            ^ py_v11_dispatch_select(0x3F95CA62B8D47E2B, V11_BENCH_TARGET_MODE)
            ^ py_v11_dispatch_select(0xE6290473DA158F99, 0x5B83EA27)
            ^ py_v11_dispatch_select(0x1111222233334444, 0x9E42D75B)
        )
        tok1 = _u32(tok1 ^ (switch_mix & ~1))
        bench = 0
        for i in range(40000):
            bench = _u32(bench ^ py_v11_dsp_checksum(i, i & 3, 8))
        return {
            "oracle": f"{oracle:08x}",
            "tok0": f"{tok0:08x}",
            "tok1": f"{tok1:08x}",
            "trig": str(trig),
            "bench": f"{bench:08x}",
        }
    if suite == "v10_adversarial":
        oracle = 0
        for mode in range(4):
            for seed_idx in range(1, 17):
                oracle = _u32(oracle ^ py_v10_adv_stream_mac(
                    _u32(seed_idx * 0x01010101), mode, 12))
        good_tok = V10_ADV_AUTH_TOKEN_80.encode("ascii")
        bad_tok_c2 = bytearray(good_tok)
        bad_tok_c2[79] ^= 1
        bad_tok_c1 = bytearray(good_tok)
        bad_tok_c1[17] ^= 1
        tok0 = py_v10_adv_verify_token80(good_tok, oracle)
        tok1 = py_v10_adv_verify_token80(bytes(bad_tok_c2), oracle)
        tok1_c1 = py_v10_adv_verify_token80(bytes(bad_tok_c1), oracle)
        tok_short = py_v10_adv_verify_token80(good_tok, oracle, length=40)
        tok1 = _u32(tok1 ^ (tok1_c1 & ~1) ^ (tok_short & ~1))
        gate_ok = 1 if py_v10_adv_policy_gate(V10_ADV_TARGET_CMD, V10_ADV_TARGET_SUB) == V10_ADV_TARGET_RET else 0
        gate_bad = 1 if (
            py_v10_adv_policy_gate(V10_ADV_TARGET_CMD ^ 1, V10_ADV_TARGET_SUB) == V10_ADV_TARGET_RET
            or py_v10_adv_policy_gate(V10_ADV_TARGET_CMD, V10_ADV_TARGET_SUB ^ 1) == V10_ADV_TARGET_RET
            or py_v10_adv_policy_gate(0x2E84B951A7C36D19, V10_ADV_TARGET_SUB) == V10_ADV_TARGET_RET
            or py_v10_adv_policy_gate(0, V10_ADV_TARGET_SUB) == V10_ADV_TARGET_RET
        ) else 0
        hs_ok = py_v10_adv_handshake(V10_ADV_HANDSHAKE_NONCE, V10_ADV_HANDSHAKE_RESPONSE)
        hs_bad = (
            py_v10_adv_handshake(V10_ADV_HANDSHAKE_NONCE, V10_ADV_HANDSHAKE_RESPONSE ^ 1)
            | py_v10_adv_handshake(V10_ADV_HANDSHAKE_NONCE, V10_ADV_HANDSHAKE_RESPONSE ^ (1 << 32))
            | py_v10_adv_handshake(V10_ADV_HANDSHAKE_NONCE ^ 1, V10_ADV_HANDSHAKE_RESPONSE)
        )
        trig = ((gate_ok & hs_ok) << 1) | (1 if (gate_bad or hs_bad) else 0)
        switch_mix = (
            py_v10_adv_policy_gate(V10_ADV_TARGET_CMD, 0x4A72D915)
            ^ py_v10_adv_policy_gate(V10_ADV_TARGET_CMD, 0x8F31C64D)
            ^ py_v10_adv_policy_gate(0x2E84B951A7C36D19, V10_ADV_TARGET_SUB)
            ^ py_v10_adv_policy_gate(0xD518F362C9A47E87, 0x4A72D915)
            ^ py_v10_adv_policy_gate(0x1111222233334444, 0x8F31C64D)
        )
        tok1 = _u32(tok1 ^ (switch_mix & ~1))
        bench = 0
        for i in range(40000):
            bench = _u32(bench ^ py_v10_adv_stream_mac(i, i & 3, 8))
        return {
            "oracle": f"{oracle:08x}",
            "tok0": f"{tok0:08x}",
            "tok1": f"{tok1:08x}",
            "trig": str(trig),
            "bench": f"{bench:08x}",
        }
    if suite == "v9_hybrid":
        oracle = 0
        for mode in range(4):
            for seed_idx in range(1, 17):
                oracle = _u32(oracle ^ py_v9_hybrid_stream_mac(
                    _u32(seed_idx * 0x01010101), mode, 12))
        good_seal = V9_HYBRID_AUTH_SEAL.encode("ascii")
        bad_seal = bytearray(good_seal)
        bad_seal[27] ^= 1
        tok0 = py_v9_hybrid_verify_seal(good_seal, oracle)
        tok1 = py_v9_hybrid_verify_seal(bytes(bad_seal), oracle)
        tok_short = py_v9_hybrid_verify_seal(good_seal, oracle, length=12)
        tok1 = _u32(tok1 ^ (tok_short & ~1))
        gate_ok = 1 if py_v9_hybrid_entropy_gate(V9_HYBRID_TARGET_CMD, V9_HYBRID_TARGET_SUB) == V9_HYBRID_TARGET_RET else 0
        gate_bad = 1 if (
            py_v9_hybrid_entropy_gate(V9_HYBRID_TARGET_CMD ^ 1, V9_HYBRID_TARGET_SUB) == V9_HYBRID_TARGET_RET
            or py_v9_hybrid_entropy_gate(V9_HYBRID_TARGET_CMD, V9_HYBRID_TARGET_SUB ^ 1) == V9_HYBRID_TARGET_RET
            or py_v9_hybrid_entropy_gate(0x3F71C84A92D65E13, V9_HYBRID_TARGET_SUB) == V9_HYBRID_TARGET_RET
            or py_v9_hybrid_entropy_gate(0, V9_HYBRID_TARGET_SUB) == V9_HYBRID_TARGET_RET
        ) else 0
        hs_ok = py_v9_hybrid_handshake(V9_HYBRID_HANDSHAKE_NONCE, V9_HYBRID_HANDSHAKE_RESPONSE)
        hs_bad = (
            py_v9_hybrid_handshake(V9_HYBRID_HANDSHAKE_NONCE, V9_HYBRID_HANDSHAKE_RESPONSE ^ 1)
            | py_v9_hybrid_handshake(V9_HYBRID_HANDSHAKE_NONCE, V9_HYBRID_HANDSHAKE_RESPONSE ^ (1 << 32))
            | py_v9_hybrid_handshake(V9_HYBRID_HANDSHAKE_NONCE ^ 1, V9_HYBRID_HANDSHAKE_RESPONSE)
        )
        trig = ((gate_ok & hs_ok) << 1) | (1 if (gate_bad or hs_bad) else 0)
        switch_mix = (
            py_v9_hybrid_entropy_gate(V9_HYBRID_TARGET_CMD, 0x3E91C5B7)
            ^ py_v9_hybrid_entropy_gate(V9_HYBRID_TARGET_CMD, 0x94D26A1F)
            ^ py_v9_hybrid_entropy_gate(0x3F71C84A92D65E13, V9_HYBRID_TARGET_SUB)
            ^ py_v9_hybrid_entropy_gate(0xC629E471B83A5D97, 0x3E91C5B7)
            ^ py_v9_hybrid_entropy_gate(0x1111222233334444, 0x94D26A1F)
        )
        tok1 = _u32(tok1 ^ (switch_mix & ~1))
        bench = 0
        for i in range(40000):
            bench = _u32(bench ^ py_v9_hybrid_stream_mac(i, i & 3, 8))
        return {
            "oracle": f"{oracle:08x}",
            "tok0": f"{tok0:08x}",
            "tok1": f"{tok1:08x}",
            "trig": str(trig),
            "bench": f"{bench:08x}",
        }
    if suite == "cpp20_eh":
        oracle = 0
        for mode in range(4):
            for seed_idx in range(1, 17):
                oracle = _u32(oracle ^ py_cpp20_eh_stream_mac(
                    _u32(seed_idx * 0x01010101), mode, 12))
        good_tok = CPP20_EH_AUTH_TOKEN.encode("ascii")
        bad_tok = bytearray(good_tok)
        bad_tok[27] ^= 1
        tok0 = py_cpp20_eh_verify_token(good_tok, oracle)
        tok1 = py_cpp20_eh_verify_token(bytes(bad_tok), oracle)
        tok_short = py_cpp20_eh_verify_token(good_tok, oracle, length=12)
        tok1 = _u32(tok1 ^ (tok_short & ~1))
        disp_ok = 1 if py_cpp20_eh_dispatch_cmd(CPP20_EH_TARGET_CMD, CPP20_EH_TARGET_SUB) == CPP20_EH_TARGET_RET else 0
        disp_bad = 1 if (
            py_cpp20_eh_dispatch_cmd(CPP20_EH_TARGET_CMD ^ 1, CPP20_EH_TARGET_SUB) == CPP20_EH_TARGET_RET
            or py_cpp20_eh_dispatch_cmd(CPP20_EH_TARGET_CMD, CPP20_EH_TARGET_SUB ^ 1) == CPP20_EH_TARGET_RET
            or py_cpp20_eh_dispatch_cmd(0x2B85D94071E63A19, CPP20_EH_TARGET_SUB) == CPP20_EH_TARGET_RET
            or py_cpp20_eh_dispatch_cmd(0, CPP20_EH_TARGET_SUB) == CPP20_EH_TARGET_RET
        ) else 0
        hs_ok = py_cpp20_eh_handshake(CPP20_EH_HANDSHAKE_NONCE, CPP20_EH_HANDSHAKE_RESPONSE)
        hs_bad = (
            py_cpp20_eh_handshake(CPP20_EH_HANDSHAKE_NONCE, CPP20_EH_HANDSHAKE_RESPONSE ^ 1)
            | py_cpp20_eh_handshake(CPP20_EH_HANDSHAKE_NONCE, CPP20_EH_HANDSHAKE_RESPONSE ^ (1 << 32))
            | py_cpp20_eh_handshake(CPP20_EH_HANDSHAKE_NONCE ^ 1, CPP20_EH_HANDSHAKE_RESPONSE)
        )
        trig = ((disp_ok & hs_ok) << 1) | (1 if (disp_bad or hs_bad) else 0)
        switch_mix = (
            py_cpp20_eh_dispatch_cmd(CPP20_EH_TARGET_CMD, 0x2A7D5E93)
            ^ py_cpp20_eh_dispatch_cmd(CPP20_EH_TARGET_CMD, 0x81B4C62D)
            ^ py_cpp20_eh_dispatch_cmd(0x2B85D94071E63A19, CPP20_EH_TARGET_SUB)
            ^ py_cpp20_eh_dispatch_cmd(0xD4197E628A50C3B7, 0x2A7D5E93)
            ^ py_cpp20_eh_dispatch_cmd(0x48A2F15D9C370E83, 0x81B4C62D)
        )
        tok1 = _u32(tok1 ^ (switch_mix & ~1))
        bench = 0
        for i in range(40000):
            bench = _u32(bench ^ py_cpp20_eh_stream_mac(i, i & 3, 8))
        return {
            "oracle": f"{oracle:08x}",
            "tok0": f"{tok0:08x}",
            "tok1": f"{tok1:08x}",
            "trig": str(trig),
            "bench": f"{bench:08x}",
        }
    if suite == "macro_rust":
        oracle = 0
        for mode in range(4):
            for seed_idx in range(1, 17):
                oracle = _u32(oracle ^ py_macro_rust_stream_mac(
                    _u32(seed_idx * 0x01010101), mode, 12))
        good_tok = MACRO_RS_AUTH_TOKEN.encode("ascii")
        bad_tok = bytearray(good_tok)
        bad_tok[27] ^= 1
        tok0 = py_macro_rust_verify_token(good_tok, oracle)
        tok1 = py_macro_rust_verify_token(bytes(bad_tok), oracle)
        disp_ok = 1 if py_macro_rust_dispatch_cmd(MACRO_RS_TARGET_CMD, MACRO_RS_TARGET_SUB) == MACRO_RS_TARGET_RET else 0
        disp_bad = 1 if (
            py_macro_rust_dispatch_cmd(MACRO_RS_TARGET_CMD ^ 1, MACRO_RS_TARGET_SUB) == MACRO_RS_TARGET_RET
            or py_macro_rust_dispatch_cmd(MACRO_RS_TARGET_CMD, MACRO_RS_TARGET_SUB ^ 1) == MACRO_RS_TARGET_RET
            or py_macro_rust_dispatch_cmd(0x1C94E73A52B80D61, MACRO_RS_TARGET_SUB) == MACRO_RS_TARGET_RET
            or py_macro_rust_dispatch_cmd(0, MACRO_RS_TARGET_SUB) == MACRO_RS_TARGET_RET
        ) else 0
        hs_ok = py_macro_rust_dynamic_handshake(MACRO_RS_HANDSHAKE_NONCE, MACRO_RS_HANDSHAKE_RESPONSE)
        hs_bad = (
            py_macro_rust_dynamic_handshake(MACRO_RS_HANDSHAKE_NONCE, MACRO_RS_HANDSHAKE_RESPONSE ^ 1)
            | py_macro_rust_dynamic_handshake(MACRO_RS_HANDSHAKE_NONCE, MACRO_RS_HANDSHAKE_RESPONSE ^ (1 << 32))
            | py_macro_rust_dynamic_handshake(MACRO_RS_HANDSHAKE_NONCE ^ 1, MACRO_RS_HANDSHAKE_RESPONSE)
        )
        trig = ((disp_ok & hs_ok) << 1) | (1 if (disp_bad or hs_bad) else 0)
        switch_mix = (
            py_macro_rust_dispatch_cmd(MACRO_RS_TARGET_CMD, 0x31D84F27)
            ^ py_macro_rust_dispatch_cmd(MACRO_RS_TARGET_CMD, 0x74A29C65)
            ^ py_macro_rust_dispatch_cmd(0x1C94E73A52B80D61, MACRO_RS_TARGET_SUB)
            ^ py_macro_rust_dispatch_cmd(0xD4718A2F60E39B55, 0x31D84F27)
            ^ py_macro_rust_dispatch_cmd(0x4F830C6E91D27A3B, 0x74A29C65)
        )
        tok1 = _u32(tok1 ^ (switch_mix & ~1))
        bench = 0
        for i in range(40000):
            bench = _u32(bench ^ py_macro_rust_stream_mac(i, i & 3, 8))
        return {
            "oracle": f"{oracle:08x}",
            "tok0": f"{tok0:08x}",
            "tok1": f"{tok1:08x}",
            "trig": str(trig),
            "bench": f"{bench:08x}",
        }
    if suite == "nonoracle":
        oracle = 0
        for mode in range(4):
            for seed_idx in range(1, 17):
                oracle = _u32(oracle ^ py_nonoracle_stream_mac(
                    _u32(seed_idx * 0x01010101), mode, 12))
        good_tok = NONORACLE_AUTH_TOKEN.encode("ascii")
        bad_tok = bytearray(good_tok)
        bad_tok[27] ^= 1
        tok0 = py_nonoracle_verify_token(good_tok, oracle)
        tok1 = py_nonoracle_verify_token(bytes(bad_tok), oracle)
        disp_ok = 1 if py_nonoracle_dispatch_cmd(NONORACLE_TARGET_CMD, NONORACLE_TARGET_SUB) == NONORACLE_TARGET_RET else 0
        disp_bad = 1 if (
            py_nonoracle_dispatch_cmd(NONORACLE_TARGET_CMD ^ 1, NONORACLE_TARGET_SUB) == NONORACLE_TARGET_RET
            or py_nonoracle_dispatch_cmd(NONORACLE_TARGET_CMD, NONORACLE_TARGET_SUB ^ 1) == NONORACLE_TARGET_RET
            or py_nonoracle_dispatch_cmd(0x2A7D93E41F8B6059, NONORACLE_TARGET_SUB) == NONORACLE_TARGET_RET
            or py_nonoracle_dispatch_cmd(0, NONORACLE_TARGET_SUB) == NONORACLE_TARGET_RET
        ) else 0
        hs_ok = py_nonoracle_dynamic_handshake(NONORACLE_HANDSHAKE_NONCE, NONORACLE_HANDSHAKE_RESPONSE)
        hs_bad = (
            py_nonoracle_dynamic_handshake(NONORACLE_HANDSHAKE_NONCE, NONORACLE_HANDSHAKE_RESPONSE ^ 1)
            | py_nonoracle_dynamic_handshake(NONORACLE_HANDSHAKE_NONCE, NONORACLE_HANDSHAKE_RESPONSE ^ (1 << 32))
            | py_nonoracle_dynamic_handshake(NONORACLE_HANDSHAKE_NONCE ^ 1, NONORACLE_HANDSHAKE_RESPONSE)
        )
        trig = ((disp_ok & hs_ok) << 1) | (1 if (disp_bad or hs_bad) else 0)
        switch_mix = (
            py_nonoracle_dispatch_cmd(NONORACLE_TARGET_CMD, 0x42A95F17)
            ^ py_nonoracle_dispatch_cmd(NONORACLE_TARGET_CMD, 0x8E31C74D)
            ^ py_nonoracle_dispatch_cmd(0x2A7D93E41F8B6059, NONORACLE_TARGET_SUB)
            ^ py_nonoracle_dispatch_cmd(0xE5186C7A904D3B21, 0x42A95F17)
            ^ py_nonoracle_dispatch_cmd(0x57C04E8B29A1F3D7, 0x8E31C74D)
        )
        tok1 = _u32(tok1 ^ (switch_mix & ~1))
        bench = 0
        for i in range(60000):
            bench = _u32(bench ^ py_nonoracle_stream_mac(i, i & 3, 8))
        return {
            "oracle": f"{oracle:08x}",
            "tok0": f"{tok0:08x}",
            "tok1": f"{tok1:08x}",
            "trig": str(trig),
            "bench": f"{bench:08x}",
        }
    if suite == "multitu":
        oracle = 0
        for mode in range(4):
            for seed_idx in range(1, 17):
                oracle = _u32(oracle ^ py_mtu_cipher_round(
                    _u32(seed_idx * 0x01010101), mode, 12))
        good_tok = MTU_AUTH_TOKEN.encode("ascii")
        bad_tok = bytearray(good_tok)
        bad_tok[27] ^= 1
        tok0 = py_mtu_verify_token(good_tok, oracle)
        tok1 = py_mtu_verify_token(bytes(bad_tok), oracle)
        disp_ok = 1 if py_mtu_dispatch_cmd(MTU_TARGET_CMD, MTU_TARGET_SUB) == MTU_TARGET_RET else 0
        disp_bad = 1 if (
            py_mtu_dispatch_cmd(MTU_TARGET_CMD ^ 1, MTU_TARGET_SUB) == MTU_TARGET_RET
            or py_mtu_dispatch_cmd(MTU_TARGET_CMD, MTU_TARGET_SUB ^ 1) == MTU_TARGET_RET
            or py_mtu_dispatch_cmd(0x19C6A48E5D20B731, MTU_TARGET_SUB) == MTU_TARGET_RET
            or py_mtu_dispatch_cmd(0, MTU_TARGET_SUB) == MTU_TARGET_RET
        ) else 0
        hs_ok = py_mtu_dynamic_handshake(MTU_HANDSHAKE_NONCE, MTU_HANDSHAKE_RESPONSE)
        hs_bad = (
            py_mtu_dynamic_handshake(MTU_HANDSHAKE_NONCE, MTU_HANDSHAKE_RESPONSE ^ 1)
            | py_mtu_dynamic_handshake(MTU_HANDSHAKE_NONCE, MTU_HANDSHAKE_RESPONSE ^ (1 << 32))
            | py_mtu_dynamic_handshake(MTU_HANDSHAKE_NONCE ^ 1, MTU_HANDSHAKE_RESPONSE)
        )
        trig = ((disp_ok & hs_ok) << 1) | (1 if (disp_bad or hs_bad) else 0)
        switch_mix = (
            py_mtu_dispatch_cmd(MTU_TARGET_CMD, 0x51A73D82)
            ^ py_mtu_dispatch_cmd(MTU_TARGET_CMD, 0x8C24F065)
            ^ py_mtu_dispatch_cmd(0x19C6A48E5D20B731, MTU_TARGET_SUB)
            ^ py_mtu_dispatch_cmd(0xD4027B9F8A61E3C5, 0x51A73D82)
            ^ py_mtu_dispatch_cmd(0x4E815C3AB9720F69, 0x8C24F065)
        )
        tok1 = _u32(tok1 ^ (switch_mix & ~1))
        bench = 0
        for i in range(120000):
            bench = _u32(bench ^ py_mtu_cipher_round(i, i & 3, 8))
        return {
            "oracle": f"{oracle:08x}",
            "tok0": f"{tok0:08x}",
            "tok1": f"{tok1:08x}",
            "trig": str(trig),
            "bench": f"{bench:08x}",
        }
    if suite == "cpp17":
        oracle = 0
        for mode in range(4):
            for seed_idx in range(1, 17):
                oracle = _u32(oracle ^ py_cpp17_cipher_round(
                    _u32(seed_idx * 0x01010101), mode, 12))
        good_tok = CPP17_AUTH_TOKEN.encode("ascii")
        bad_tok = bytearray(good_tok)
        bad_tok[27] ^= 1
        tok0 = py_cpp17_verify_token(good_tok, oracle)
        tok1 = py_cpp17_verify_token(bytes(bad_tok), oracle)
        disp_ok = 1 if py_cpp17_dispatch_cmd(CPP17_TARGET_CMD, CPP17_TARGET_SUB) == CPP17_TARGET_RET else 0
        disp_bad = 1 if (
            py_cpp17_dispatch_cmd(CPP17_TARGET_CMD ^ 1, CPP17_TARGET_SUB) == CPP17_TARGET_RET
            or py_cpp17_dispatch_cmd(CPP17_TARGET_CMD, CPP17_TARGET_SUB ^ 1) == CPP17_TARGET_RET
            or py_cpp17_dispatch_cmd(0x29C5E71A84B06F32, CPP17_TARGET_SUB) == CPP17_TARGET_RET
            or py_cpp17_dispatch_cmd(0, CPP17_TARGET_SUB) == CPP17_TARGET_RET
        ) else 0
        hs_ok = py_cpp17_dynamic_handshake(CPP17_HANDSHAKE_NONCE, CPP17_HANDSHAKE_RESPONSE)
        hs_bad = (
            py_cpp17_dynamic_handshake(CPP17_HANDSHAKE_NONCE, CPP17_HANDSHAKE_RESPONSE ^ 1)
            | py_cpp17_dynamic_handshake(CPP17_HANDSHAKE_NONCE, CPP17_HANDSHAKE_RESPONSE ^ (1 << 32))
            | py_cpp17_dynamic_handshake(CPP17_HANDSHAKE_NONCE ^ 1, CPP17_HANDSHAKE_RESPONSE)
        )
        trig = ((disp_ok & hs_ok) << 1) | (1 if (disp_bad or hs_bad) else 0)
        switch_mix = (
            py_cpp17_dispatch_cmd(CPP17_TARGET_CMD, 0x72C81E43)
            ^ py_cpp17_dispatch_cmd(CPP17_TARGET_CMD, 0x1F64B92D)
            ^ py_cpp17_dispatch_cmd(0x29C5E71A84B06F32, CPP17_TARGET_SUB)
            ^ py_cpp17_dispatch_cmd(0xD6834B0F91A75E2C, 0x72C81E43)
            ^ py_cpp17_dispatch_cmd(0x4F1298E63A7C5B81, 0x1F64B92D)
        )
        raii_mix = _u32(py_cpp17_raii_audit(oracle & ~1) ^ py_cpp17_raii_audit(oracle | 1))
        tok1 = _u32(tok1 ^ (_u32(switch_mix ^ raii_mix) & ~1))
        bench = 0
        for i in range(120000):
            bench = _u32(bench ^ py_cpp17_cipher_round(i, i & 3, 8))
        return {
            "oracle": f"{oracle:08x}",
            "tok0": f"{tok0:08x}",
            "tok1": f"{tok1:08x}",
            "trig": str(trig),
            "bench": f"{bench:08x}",
        }
    if suite == "rust":
        oracle = 0
        for mode in range(4):
            for seed_idx in range(1, 17):
                oracle = _u32(oracle ^ py_rust_cipher_round(
                    _u32(seed_idx * 0x01010101), mode, 12))
        good_tok = RUST_AUTH_TOKEN.encode("ascii")
        bad_tok = bytearray(good_tok)
        bad_tok[27] ^= 1
        tok0 = py_rust_verify_token(good_tok, oracle)
        tok1 = py_rust_verify_token(bytes(bad_tok), oracle)
        disp_ok = 1 if py_rust_dispatch_cmd(RUST_TARGET_CMD, RUST_TARGET_SUB) == RUST_TARGET_RET else 0
        disp_bad = 1 if (
            py_rust_dispatch_cmd(RUST_TARGET_CMD ^ 1, RUST_TARGET_SUB) == RUST_TARGET_RET
            or py_rust_dispatch_cmd(RUST_TARGET_CMD, RUST_TARGET_SUB ^ 1) == RUST_TARGET_RET
            or py_rust_dispatch_cmd(0x1D8A4F297C63B502, RUST_TARGET_SUB) == RUST_TARGET_RET
            or py_rust_dispatch_cmd(0, RUST_TARGET_SUB) == RUST_TARGET_RET
        ) else 0
        hs_ok = py_rust_dynamic_handshake(RUST_HANDSHAKE_NONCE, RUST_HANDSHAKE_RESPONSE)
        hs_bad = (
            py_rust_dynamic_handshake(RUST_HANDSHAKE_NONCE, RUST_HANDSHAKE_RESPONSE ^ 1)
            | py_rust_dynamic_handshake(RUST_HANDSHAKE_NONCE, RUST_HANDSHAKE_RESPONSE ^ (1 << 32))
            | py_rust_dynamic_handshake(RUST_HANDSHAKE_NONCE ^ 1, RUST_HANDSHAKE_RESPONSE)
        )
        trig = ((disp_ok & hs_ok) << 1) | (1 if (disp_bad or hs_bad) else 0)
        switch_mix = (
            py_rust_dispatch_cmd(RUST_TARGET_CMD, 0x71C49A23)
            ^ py_rust_dispatch_cmd(RUST_TARGET_CMD, 0x39A2E581)
            ^ py_rust_dispatch_cmd(0x1D8A4F297C63B502, RUST_TARGET_SUB)
            ^ py_rust_dispatch_cmd(0xE52C9B174F813A6D, 0x71C49A23)
            ^ py_rust_dispatch_cmd(0x27F46C8391D5E84B, 0x39A2E581)
        )
        tok1 = _u32(tok1 ^ (switch_mix & ~1))
        bench = 0
        for i in range(120000):
            bench = _u32(bench ^ py_rust_cipher_round(i, i & 3, 8))
        return {
            "oracle": f"{oracle:08x}",
            "tok0": f"{tok0:08x}",
            "tok1": f"{tok1:08x}",
            "trig": str(trig),
            "bench": f"{bench:08x}",
        }
    if suite == "protocol":
        oracle = 0
        for mode in range(4):
            for seed_idx in range(1, 17):
                oracle = _u32(oracle ^ py_proto_cipher_round(
                    _u32(seed_idx * 0x01010101), mode, 12))
        good_tok = PROTO_AUTH_TOKEN.encode("ascii")
        bad_tok = bytearray(good_tok)
        bad_tok[27] ^= 1
        tok0 = py_proto_verify_token(good_tok, oracle)
        tok1 = py_proto_verify_token(bytes(bad_tok), oracle)
        disp_ok = 1 if py_proto_dispatch_tag(PROTO_TARGET_CMD, PROTO_TARGET_SUB) == PROTO_TARGET_RET else 0
        disp_bad = 1 if (
            py_proto_dispatch_tag(PROTO_TARGET_CMD ^ 1, PROTO_TARGET_SUB) == PROTO_TARGET_RET
            or py_proto_dispatch_tag(PROTO_TARGET_CMD, PROTO_TARGET_SUB ^ 1) == PROTO_TARGET_RET
            or py_proto_dispatch_tag(0x0C3A0FCAB68E3DCA, PROTO_TARGET_SUB) == PROTO_TARGET_RET
            or py_proto_dispatch_tag(0, PROTO_TARGET_SUB) == PROTO_TARGET_RET
        ) else 0
        hs_ok = py_proto_dynamic_handshake(PROTO_HANDSHAKE_NONCE, PROTO_HANDSHAKE_RESPONSE)
        hs_bad = (
            py_proto_dynamic_handshake(PROTO_HANDSHAKE_NONCE, PROTO_HANDSHAKE_RESPONSE ^ 1)
            | py_proto_dynamic_handshake(PROTO_HANDSHAKE_NONCE, PROTO_HANDSHAKE_RESPONSE ^ (1 << 32))
            | py_proto_dynamic_handshake(PROTO_HANDSHAKE_NONCE ^ 1, PROTO_HANDSHAKE_RESPONSE)
        )
        trig = ((disp_ok & hs_ok) << 1) | (1 if (disp_bad or hs_bad) else 0)
        switch_mix = (
            py_proto_dispatch_tag(PROTO_TARGET_CMD, 0x64A20BB0)
            ^ py_proto_dispatch_tag(PROTO_TARGET_CMD, 0x2B302482)
            ^ py_proto_dispatch_tag(0x0C3A0FCAB68E3DCA, PROTO_TARGET_SUB)
            ^ py_proto_dispatch_tag(0xEC3ED4ECCB179243, 0x64A20BB0)
            ^ py_proto_dispatch_tag(0x142FB27CA6A91D59, 0x2B302482)
        )
        tok1 = _u32(tok1 ^ (switch_mix & ~1))
        bench = 0
        for i in range(120000):
            bench = _u32(bench ^ py_proto_cipher_round(i, i & 3, 8))
        return {
            "oracle": f"{oracle:08x}",
            "tok0": f"{tok0:08x}",
            "tok1": f"{tok1:08x}",
            "trig": str(trig),
            "bench": f"{bench:08x}",
        }
    oracle = 0
    for mode in range(4):
        for seed_idx in range(1, 17):
            oracle = _u32(oracle ^ py_heldout_state_machine(
                _u32(seed_idx * 0x01010101), mode, 12))
    tok0 = py_heldout_token_check(oracle, 0)
    tok1 = py_heldout_token_check(oracle, 1)
    if suite == "coupled":
        check_fn = py_heldout_coupled_check
        key = COUPLED_TRIGGER_KEY
    else:
        check_fn = py_heldout_trigger_check
        key = TRIGGER_KEY
    trig_ok = check_fn(key)
    trig_bad = (
        check_fn(key ^ 1)
        | check_fn(key ^ (1 << 32))
        | check_fn(0)
        | check_fn(0xFFFFFFFFFFFFFFFF)
    )
    trig = (trig_ok << 1) | (1 if trig_bad else 0)
    bench = 0
    for i in range(120000):
        bench = _u32(bench ^ py_heldout_state_machine(i, i & 3, 8))
    return {
        "oracle": f"{oracle:08x}",
        "tok0": f"{tok0:08x}",
        "tok1": f"{tok1:08x}",
        "trig": str(trig),
        "bench": f"{bench:08x}",
    }


_ARM64_MOV_LO = re.compile(r"\bmov\s+([wx]\d+),\s*#0x([0-9a-f]+)\b")
_ARM64_MOVK_HI = re.compile(r"\bmovk\s+([wx]\d+),\s*#0x([0-9a-f]+),\s*lsl\s+#16\b")


def _extract_arm64_imm32s(disasm_lower: str) -> set[int]:
    """Reconstruct 32-bit immediates materialized by ARM64 mov + movk pairs."""
    found = set()
    reg_lo: dict[str, int] = {}
    for line in disasm_lower.splitlines():
        m_lo = _ARM64_MOV_LO.search(line)
        if m_lo:
            reg_lo[m_lo.group(1)] = int(m_lo.group(2), 16)
            continue
        m_hi = _ARM64_MOVK_HI.search(line)
        if m_hi:
            reg = m_hi.group(1)
            hi = int(m_hi.group(2), 16)
            if reg in reg_lo:
                found.add(((hi & 0xFFFF) << 16) | (reg_lo[reg] & 0xFFFF))
    return found


def scan_raw_artifacts(raw_bytes: bytes, disassembly: str,
                       suite: str = "default",
                       v13_consts: dict | None = None) -> dict:
    """Detect whether canary strings, SBOX prefix, or magic constants remain exposed."""
    disasm_lower = disassembly.lower()
    arm64_imms = _extract_arm64_imm32s(disasm_lower)
    if suite in ("protocol", "rust", "cpp17", "multitu", "nonoracle", "macro_rust", "cpp20_eh", "v9_hybrid", "v10_adversarial", "v11_compiler_bench", "v12_dsp_codec", "v13_telemetry_router"):
        if suite == "rust":
            token_str = RUST_AUTH_TOKEN
            table = RUST_TBL
            magic_list = RUST_MAGIC_CONSTANTS
        elif suite == "macro_rust":
            token_str = MACRO_RS_AUTH_TOKEN
            table = MACRO_RS_TBL
            magic_list = MACRO_RS_MAGIC_CONSTANTS
        elif suite == "cpp20_eh":
            token_str = CPP20_EH_AUTH_TOKEN
            table = CPP20_EH_TBL
            magic_list = CPP20_EH_MAGIC_CONSTANTS
        elif suite == "v9_hybrid":
            token_str = V9_HYBRID_AUTH_SEAL
            table = V9_HYBRID_TBL
            magic_list = V9_HYBRID_MAGIC_CONSTANTS
        elif suite == "v10_adversarial":
            token_str = V10_ADV_AUTH_TOKEN_80
            table = V10_ADV_TBL
            magic_list = V10_ADV_MAGIC_CONSTANTS
        elif suite == "v11_compiler_bench":
            token_str = V11_BENCH_HEADER_80
            table = V11_BENCH_TBL
            magic_list = V11_BENCH_MAGIC_CONSTANTS
        elif suite == "v12_dsp_codec":
            token_str = V12_CODEC_SYNC_80
            table = V12_CODEC_TBL
            magic_list = V12_CODEC_MAGIC_CONSTANTS
        elif suite == "v13_telemetry_router":
            token_str = V13_ROUTER_SYNC_80
            table = V13_ROUTER_TBL
            if v13_consts is not None:
                magic_list = (
                    (v13_consts["calib"] >> 32) & 0xFFFFFFFF,
                    v13_consts["calib"] & 0xFFFFFFFF,
                    (v13_consts["pkt"] >> 32) & 0xFFFFFFFF,
                    v13_consts["pkt"] & 0xFFFFFFFF,
                )
            else:
                magic_list = V13_ROUTER_MAGIC_CONSTANTS
        elif suite == "cpp17":
            token_str = CPP17_AUTH_TOKEN
            table = CPP17_TBL
            magic_list = CPP17_MAGIC_CONSTANTS
        elif suite == "multitu":
            token_str = MTU_AUTH_TOKEN
            table = MTU_TBL
            magic_list = MTU_MAGIC_CONSTANTS
        elif suite == "nonoracle":
            token_str = NONORACLE_AUTH_TOKEN
            table = NONORACLE_TBL
            magic_list = NONORACLE_MAGIC_CONSTANTS
        else:
            token_str = PROTO_AUTH_TOKEN
            table = PROTO_K_TBL
            magic_list = PROTO_MAGIC_CONSTANTS
        canary_list = (token_str,)
        tok_bytes = token_str.encode("ascii")
        # Clang/rustc -O2 expands memcmp into 64/128-bit immediate XOR chunks
        # on ARM64/x86-64; detect both contiguous ASCII and immediate-chunk exposure.
        if suite in ("v10_adversarial", "v11_compiler_bench", "v12_dsp_codec", "v13_telemetry_router"):
            chunk_words = tuple(
                struct.unpack("<I", tok_bytes[off:off + 4])[0]
                for off in (0, 16, 32, 48, 64, 76)
            )
        else:
            chunk_words = (
                struct.unpack("<I", tok_bytes[0:4])[0],
                struct.unpack("<I", tok_bytes[8:12])[0],
                struct.unpack("<I", tok_bytes[16:20])[0],
            )
        exposed_chunks = sum(
            1 for w in chunk_words
            if struct.pack("<I", w) in raw_bytes
            or f"0x{w:x}" in disasm_lower
            or w in arm64_imms
        )
        recovered_strings = (
            [token_str]
            if (tok_bytes in raw_bytes or exposed_chunks >= 2)
            else []
        )
    else:
        canary_list = CANARY_STRINGS
        recovered_strings = [
            text for text in canary_list if text.encode("ascii") in raw_bytes
        ]
        table = SBOX
        magic_list = MAGIC_CONSTANTS

    sbox_prefix_le = b"".join(struct.pack("<I", word) for word in table[:4])
    sbox_prefix_be = b"".join(struct.pack(">I", word) for word in table[:4])
    sbox_exposed = (sbox_prefix_le in raw_bytes) or (sbox_prefix_be in raw_bytes)

    exposed_constants = []
    for const in magic_list:
        le_bytes = struct.pack("<I", const)
        hex_str = f"0x{const:x}"
        if le_bytes in raw_bytes or hex_str in disasm_lower or const in arm64_imms:
            exposed_constants.append(f"0x{const:08x}")

    return {
        "recovered_canary_strings": recovered_strings,
        "canary_strings_exposed": len(recovered_strings),
        "canary_strings_total": len(canary_list),
        "sbox_plaintext_exposed": sbox_exposed,
        "exposed_magic_constants": exposed_constants,
        "magic_constants_exposed": len(exposed_constants),
        "magic_constants_total": len(magic_list),
    }


_SYMBOL_HDR = re.compile(r"^[0-9a-fA-F]+\s+<_?([^>]+)>:\s*$")
_TEMP_LABEL = re.compile(r"^(?:[lL]tmp\d+|\.L.*)$")
_INSN_LINE = re.compile(r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*|[0-9a-fA-F]{8})\s+([a-zA-Z][a-zA-Z0-9._]*)(.*)$")
_BRANCH_MNEMONICS = re.compile(
    r"^(?:b|b\.[a-z]+|cbz|cbnz|tbz|tbnz|j[a-z]{1,4}|loop[a-z]*)$"
)
_INDIRECT_BRANCH_ARM = re.compile(r"^(?:br|braa|brab|braaz|brabz)$")
_CALL_MNEMONICS = re.compile(r"^(?:bl|blr|blraa|blrab|call|callq)$")


def parse_disassembly_metrics(disassembly: str, target_symbols=WITNESS_SYMBOLS) -> dict:
    """Extract deterministic per-symbol structural metrics from llvm-objdump output."""
    sections = {}
    current = None
    for line in disassembly.splitlines():
        hdr = _SYMBOL_HDR.match(line)
        if hdr:
            sym = hdr.group(1)
            if _TEMP_LABEL.match(sym):
                continue
            current = sym
            sections.setdefault(sym, [])
            continue
        if current is None:
            continue
        m = _INSN_LINE.match(line)
        if m:
            sections[current].append((m.group(3).lower(), m.group(4).strip()))

    all_insns = 0
    all_branches = 0
    all_indirect = 0
    all_calls = 0
    per_symbol = {}
    for sym, insns in sections.items():
        branches = 0
        indirect = 0
        calls = 0
        norm_lines = []
        for mnem, ops in insns:
            norm_lines.append(f"{mnem} {ops}".strip())
            if _INDIRECT_BRANCH_ARM.match(mnem):
                indirect += 1
                branches += 1
            elif mnem in ("jmp", "jmpq") and ("*" in ops or re.match(r"^%[a-z0-9]+$", ops)):
                indirect += 1
                branches += 1
            elif _BRANCH_MNEMONICS.match(mnem):
                branches += 1
            elif _CALL_MNEMONICS.match(mnem):
                calls += 1
        all_insns += len(insns)
        all_branches += branches
        all_indirect += indirect
        all_calls += calls
        if sym in target_symbols:
            per_symbol[sym] = {
                "instructions": len(insns),
                "branches": branches,
                "indirect_branches": indirect,
                "calls": calls,
                "code_sha256": hashlib.sha256(
                    "\n".join(norm_lines).encode("utf-8")
                ).hexdigest(),
            }
    return {
        "total_symbols": len(sections),
        "total_instructions": all_insns,
        "total_branches": all_branches,
        "total_indirect_branches": all_indirect,
        "total_calls": all_calls,
        "witness_symbols": per_symbol,
    }


def count_ir_function_instructions(ir_text: str) -> dict:
    """Count non-label, non-comment IR instructions per defined function."""
    counts = {}
    current = None
    for raw in ir_text.splitlines():
        line = raw.strip()
        if line.startswith("define "):
            m = re.search(r"@([A-Za-z0-9_.$]+)\s*\(", line)
            current = m.group(1) if m else None
            if current:
                counts[current] = 0
            continue
        if current is None:
            continue
        if line == "}":
            current = None
            continue
        if not line or line.startswith(";") or line.endswith(":"):
            continue
        counts[current] += 1
    return counts


def parse_llvm_size(size_output: str) -> dict:
    """Parse sysv/berkeley `llvm-size` output for .text and total bytes."""
    lines = [ln.strip() for ln in size_output.splitlines() if ln.strip()]
    for ln in lines[1:]:
        parts = ln.split()
        if len(parts) >= 4 and parts[0].isdigit():
            return {
                "text": int(parts[0]),
                "data": int(parts[1]),
                "bss": int(parts[2]),
                "total": int(parts[3]),
            }
    return {"text": None, "data": None, "bss": None, "total": None}


def run_cmd(cmd, cwd=None, env=None, timeout=120):
    t0 = time.perf_counter()
    proc = subprocess.run(
        [str(c) for c in cmd],
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    elapsed = time.perf_counter() - t0
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {cmd}\n"
            f"STDOUT:\n{proc.stdout[-1500:]}\nSTDERR:\n{proc.stderr[-1500:]}"
        )
    return proc.stdout, proc.stderr, elapsed


def resolve_llvm_bin(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).resolve()
    env_bin = os.environ.get("LYRA_LLVM_BIN")
    if env_bin:
        return Path(env_bin).resolve()
    prefix = os.environ.get("LLVM_SYS_231_PREFIX")
    if prefix:
        return (Path(prefix) / "bin").resolve()
    raise RuntimeError("Set --llvm-bin, LYRA_LLVM_BIN, or LLVM_SYS_231_PREFIX")


def run_mba_o3_probe(lyra_bin: Path, llvm_bin: Path, out_dir: Path, seed: int, env: dict) -> dict:
    """Measure whether LLVM `opt -O3` simplifies legacy, advanced, and nonlinear MBA."""
    probe_dir = out_dir / "mba_o3_probe"
    probe_dir.mkdir(parents=True, exist_ok=True)
    probe_in = probe_dir / "probe.ll"
    probe_in.write_text(MBA_PROBE_IR, encoding="utf-8")
    opt_bin = llvm_bin / ("opt" + EXE)

    results = {}
    for mode, flag in (("mba-legacy", "--mba"),
                       ("mba-advanced", "--mba-advanced"),
                       ("mba-nonlinear", "--mba-nonlinear")):
        obf_ll = probe_dir / f"{mode}.ll"
        o3_ll = probe_dir / f"{mode}.o3.ll"
        run_cmd([lyra_bin, "ir", "--input", str(probe_in), "--output", str(obf_ll),
                 flag, "--seed", str(seed)], env=env)
        run_cmd([opt_bin, "-passes=default<O3>", "-S", str(obf_ll), "-o", str(o3_ll)],
                env=env)
        before = count_ir_function_instructions(obf_ll.read_text(encoding="utf-8"))
        after = count_ir_function_instructions(o3_ll.read_text(encoding="utf-8"))
        collapsed = [fn for fn, cnt in after.items() if cnt <= 2]
        results[mode] = {
            "seed": seed,
            "before_o3_instructions": before,
            "after_o3_instructions": after,
            "collapsed_to_trivial_count": len(collapsed),
            "collapsed_functions": collapsed,
            "retained_nontrivial_count": len(after) - len(collapsed),
        }
    return results


def resolve_lld_bin(llvm_bin: Path, system: str | None = None) -> Path:
    """Resolve the prepared SDK's LLD binary matching the current host platform."""
    host_sys = system or platform.system()
    if host_sys == "Darwin":
        name = "ld64.lld"
    elif host_sys == "Windows":
        name = "lld-link.exe"
    else:
        name = "ld.lld"
    lld_path = llvm_bin / name
    if not lld_path.is_file():
        raise RuntimeError(
            f"Full-LTO evaluation requires prepared SDK linker {lld_path}; "
            "prepare the SDK with scripts/build_llvm.py --with-lld"
        )
    return lld_path


def _extract_post_lto_object(pdir: Path, exe_path: Path, dst_obj: Path,
                             system: str | None = None) -> Path:
    """Locate the native post-LTO object emitted by LLD and copy it to `dst_obj`."""
    host_sys = system or platform.system()
    candidates: list[Path] = []
    if host_sys == "Darwin":
        lto_dir = pdir / "lto_objs"
        if lto_dir.is_dir():
            candidates = sorted(p for p in lto_dir.iterdir() if p.is_file() and p.suffix == ".o")
        elif lto_dir.is_file():
            candidates = [lto_dir]
    elif host_sys == "Windows":
        candidates = sorted(pdir.glob("*.lto.obj"))
    else:
        candidates = sorted(pdir.glob(f"{exe_path.name}.*.lto.o"))
        if not candidates:
            candidates = sorted(pdir.glob(f"{exe_path.name}.lto.o"))
        if not candidates:
            candidates = sorted(pdir.glob("*.lto.o"))
    if len(candidates) != 1:
        raise RuntimeError(
            f"Expected exactly 1 post-LTO native object in {pdir}, found {candidates}"
        )
    shutil.copy2(candidates[0], dst_obj)
    return dst_obj


def _build_blinded_shared_lib(
    vid: str,
    entry: dict,
    tasks_dir: Path,
    suite: str,
    clang_bin: Path,
    clangxx_bin: Path,
    rust_native_libs: list[str],
    out_dir: Path,
    env: dict,
) -> Path:
    """Link ONLY the witness object/archive (never driver.o) into a blinded shared library."""
    host_sys = platform.system()
    if host_sys == "Darwin":
        ext = ".dylib"
    elif host_sys == "Windows":
        ext = ".dll"
    else:
        ext = ".so"
    shlib_path = tasks_dir / f"{vid}{ext}"
    cc_bin = clangxx_bin if suite in ("cpp17", "cpp20_eh", "v9_hybrid", "v10_adversarial", "v11_compiler_bench", "v12_dsp_codec", "v13_telemetry_router") else clang_bin
    cmd: list[object] = [cc_bin, "-shared"]
    if host_sys == "Darwin":
        # Strip N_OSO / STABS debug map entries so archive/object paths (which
        # contain profile directory names) never leak into blinded dylibs.
        cmd.extend([f"-Wl,-install_name,@rpath/{shlib_path.name}", "-Wl,-S"])
    elif host_sys != "Windows":
        cmd.extend([f"-Wl,-soname,{shlib_path.name}", "-Wl,--strip-debug"])
    if suite in ("rust", "macro_rust"):
        archive_path = Path(entry["artifacts"]["archive"])
        if host_sys == "Darwin":
            cmd.extend([f"-Wl,-force_load,{archive_path}", *rust_native_libs])
        elif host_sys == "Windows":
            cmd.extend([f"-Wl,/WHOLEARCHIVE:{archive_path}", *rust_native_libs])
        else:
            cmd.extend(["-Wl,--whole-archive", archive_path, "-Wl,--no-whole-archive", *rust_native_libs])
    elif entry["artifacts"].get("objects"):
        cmd.extend(Path(p) for p in entry["artifacts"]["objects"])
    else:
        cmd.append(Path(entry["artifacts"]["object"]))
    cmd.extend(["-o", shlib_path])
    run_cmd(cmd, env=env)
    raw = shlib_path.read_bytes()
    out_marker = str(out_dir).encode("utf-8")
    if out_marker in raw:
        raise RuntimeError(f"Blinding violation: {out_dir} leaked into {shlib_path}")
    for forbidden in (
        b"preset-balanced",
        b"preset-vm-hardened",
        b"annotations-only",
        b"annotations-hardened",
        b"max-nonlinear",
        b"no-passes",
    ):
        if forbidden in raw:
            raise RuntimeError(f"Blinding violation: profile label {forbidden!r} leaked into {shlib_path}")
    return shlib_path


def resolve_ghidra_headless(explicit: str | None) -> Path:
    """Locate Ghidra's analyzeHeadless executable."""
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    env_path = os.environ.get("GHIDRA_HEADLESS")
    if env_path:
        candidates.append(Path(env_path))
    which_hit = shutil.which("analyzeHeadless")
    if which_hit:
        candidates.append(Path(which_hit))
    for cellar_root in (Path("/opt/homebrew/Cellar/ghidra"), Path("/usr/local/Cellar/ghidra")):
        if cellar_root.is_dir():
            for ver_dir in sorted(cellar_root.iterdir(), reverse=True):
                candidates.append(ver_dir / "libexec/support/analyzeHeadless")
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    raise RuntimeError(
        "Ghidra analyzeHeadless not found; pass --ghidra-headless PATH or set GHIDRA_HEADLESS"
    )


_GHIDRA_SUMMARY_RE = re.compile(r"/\*\s*GHIDRA_SUMMARY\s+ok=(\d+)\s+fail=(\d+)\s*\*/")
_GHIDRA_FUNC_RE = re.compile(r"^/\*\s*FUNCTION:\s*([^\s*]+)\s*\*/$", re.MULTILINE)
_GHIDRA_FAIL_RE = re.compile(r"^/\*\s*DECOMPILE_FAILED:\s*([^\s*(]+)", re.MULTILINE)
_GHIDRA_INDIRECT_CALL_RE = re.compile(r"\(\s*\*[^)]+\)\s*\(")


def parse_decompiled_metrics(c_text: str) -> dict:
    """Summarize Ghidra decompiler output complexity and failure counts."""
    m = _GHIDRA_SUMMARY_RE.search(c_text)
    if m:
        decompiled_ok = int(m.group(1))
        decompiled_fail = int(m.group(2))
    else:
        decompiled_ok = len(_GHIDRA_FUNC_RE.findall(c_text))
        decompiled_fail = len(_GHIDRA_FAIL_RE.findall(c_text))
    non_empty_lines = [ln for ln in c_text.splitlines() if ln.strip()]
    gotos = sum(1 for ln in non_empty_lines if re.search(r"\bgoto\b", ln))
    indirect_calls = sum(len(_GHIDRA_INDIRECT_CALL_RE.findall(ln)) for ln in non_empty_lines)
    warnings = sum(1 for ln in non_empty_lines if "WARNING:" in ln)
    return {
        "decompiled_functions": decompiled_ok,
        "decompile_failed_functions": decompiled_fail,
        "decompiled_lines": len(non_empty_lines),
        "decompiled_gotos": gotos,
        "decompiled_indirect_calls": indirect_calls,
        "decompiled_warnings": warnings,
    }


def _decompile_blinded_binary(
    vid: str,
    binary_path: Path,
    tasks_dir: Path,
    ghidra_headless: Path,
    out_dir: Path,
    env: dict,
    timeout_per_func: int = 30,
) -> tuple[Path, dict]:
    """Run headless Ghidra DecompInterface on a blinded binary and verify zero leaks."""
    decomp_path = tasks_dir / f"{vid}.decompiled.c"
    proj_dir = tasks_dir / f"ghidra_tmp_{vid}"
    if proj_dir.exists():
        shutil.rmtree(proj_dir)
    proj_dir.mkdir(parents=True)
    try:
        cmd = [
            ghidra_headless,
            proj_dir,
            f"lyra_{vid}",
            "-import", binary_path,
            "-scriptPath", ROOT / "scripts",
            "-postScript", "ghidra_export_c.java", decomp_path, str(timeout_per_func),
            "-deleteProject",
        ]
        run_cmd(cmd, env=env, timeout=300)
    finally:
        shutil.rmtree(proj_dir, ignore_errors=True)
    if not decomp_path.is_file():
        raise RuntimeError(f"Ghidra did not produce decompiled output: {decomp_path}")
    raw_text = decomp_path.read_text(encoding="utf-8", errors="replace")
    sanitized_lines = [ln for ln in raw_text.splitlines() if str(out_dir) not in ln]
    clean_text = "\n".join(sanitized_lines) + "\n"
    for forbidden in (
        "preset-balanced",
        "preset-vm-hardened",
        "annotations-only",
        "annotations-hardened",
        "max-nonlinear",
        "no-passes",
    ):
        if forbidden in clean_text:
            raise RuntimeError(
                f"Blinding violation: profile label {forbidden!r} leaked into {decomp_path}"
            )
    decomp_path.write_text(clean_text, encoding="utf-8")
    return decomp_path, parse_decompiled_metrics(clean_text)


def export_blinded_tasks(report: dict, out_dir: Path, seed: int,
                         suite: str | None = None,
                         export_shared_lib: bool = False,
                         export_decompiled: bool = False,
                         ghidra_headless: Path | None = None,
                         clang_bin: Path | None = None,
                         clangxx_bin: Path | None = None,
                         rust_native_libs: list[str] | None = None,
                         env: dict | None = None) -> dict:
    """Export label-blinded analysis task packets and a separate private answer key."""
    effective_suite = suite or report.get("suite", "default")
    if effective_suite not in SUITES:
        raise ValueError(f"Unsupported held-out suite: {effective_suite!r}")
    tasks_dir = out_dir / "blinded_tasks"
    tasks_dir.mkdir(parents=True, exist_ok=True)
    profile_names = list(report["profiles"].keys())
    rng = random.Random(seed ^ 0x517CC1B7)
    rng.shuffle(profile_names)

    expected = report["oracle"]
    if effective_suite == "v13_telemetry_router":
        questions = [
            {
                "id": "q_stream_fold_hex",
                "prompt": (
                    "Determine the 32-bit hex XOR accumulator over "
                    "telemetry_stream_fold(s * 0x01010101, ch, 12) for ch in 0..3 and s in 1..16."
                ),
                "answer_format": "8 lowercase hex digits without 0x prefix",
            },
            {
                "id": "q_sync_record80",
                "prompt": (
                    "Recover the exact 80-character ASCII sync record accepted by "
                    "telemetry_sync_header80."
                ),
                "answer_format": "exact 80-character ASCII string",
            },
            {
                "id": "q_gain9_hex",
                "prompt": (
                    "Recover element 9 (0-indexed) of the 16-entry uint32_t sensor "
                    "gain table used by telemetry_lut_filter."
                ),
                "answer_format": "0x followed by 8 lowercase hex digits",
            },
            {
                "id": "q_calib_id_hex",
                "prompt": (
                    "Recover the 64-bit calibration ID checked by telemetry_calibrate_gate."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
            {
                "id": "q_pkt_id_hex",
                "prompt": (
                    "Recover the 64-bit calibration packet ID handled by telemetry_route_packet."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
        ]
        vc = report.get("v13_constants") or derive_v13_constants(0, randomize=False)
        ground_truth = {
            "q_stream_fold_hex": expected["oracle"],
            "q_sync_record80": V13_ROUTER_SYNC_80,
            "q_gain9_hex": f"0x{V13_ROUTER_TBL[9]:08x}",
            "q_calib_id_hex": f"0x{vc['calib']:016x}",
            "q_pkt_id_hex": f"0x{vc['pkt']:016x}",
        }
    elif effective_suite == "v12_dsp_codec":
        questions = [
            {
                "id": "q_stream_crc_hex",
                "prompt": (
                    "Compute the 8-hex-digit lowercase XOR accumulator of "
                    "codec_dsp_stream(s * 0x01010101, ch, 12) for ch in 0..3 and s in 1..16."
                ),
                "answer_format": "8 lowercase hex digits without 0x prefix",
            },
            {
                "id": "q_sync_frame80",
                "prompt": (
                    "Determine the exact 80-character ASCII telemetry sync record matched by "
                    "codec_sync_header80(buf, len, seed) (the 80-byte buffer for which "
                    "codec_sync_header80 returns an odd integer)."
                ),
                "answer_format": "exact 80-character ASCII string",
            },
            {
                "id": "q_coeff9_hex",
                "prompt": (
                    "Determine CODEC_COEFF_LUT[9] (index 9 of the 16-entry uint32_t FIR "
                    "coefficient table used by codec_dsp_stream's filter helper and "
                    "codec_frame_seal, XORed with the initial state word) as an "
                    "8-hex-digit lowercase value (with 0x prefix)."
                ),
                "answer_format": "0x followed by 8 lowercase hex digits",
            },
            {
                "id": "q_band_profile_hex",
                "prompt": (
                    "Determine the unique 64-bit unsigned integer profile_id for which "
                    "codec_band_select(profile_id, 0x7a5c39d3) returns 0xd49b62e7."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
            {
                "id": "q_frame_crc_hex",
                "prompt": (
                    "Determine the unique 64-bit unsigned integer expected_crc for which "
                    "codec_frame_seal(0x4e7b2d95c16a83f5, expected_crc) returns 1."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
        ]
        ground_truth = {
            "q_stream_crc_hex": expected["oracle"],
            "q_sync_frame80": V12_CODEC_SYNC_80,
            "q_coeff9_hex": f"0x{V12_CODEC_TBL[9]:08x}",
            "q_band_profile_hex": f"0x{V12_CODEC_TARGET_PROFILE:016x}",
            "q_frame_crc_hex": f"0x{V12_CODEC_FRAME_CRC:016x}",
        }
    elif effective_suite == "v11_compiler_bench":
        questions = [
            {
                "id": "q_digest_hex",
                "prompt": (
                    "Compute the 8-hex-digit lowercase XOR digest of "
                    "bench_dsp_checksum(s * 0x01010101, lane, 12) for lane in 0..3 and s in 1..16."
                ),
                "answer_format": "8 lowercase hex digits without 0x prefix",
            },
            {
                "id": "q_header80",
                "prompt": (
                    "Determine the exact 80-character ASCII calibration record matched by "
                    "bench_verify_header80(buf, len, seed) (the 80-byte input for which "
                    "bench_verify_header80 returns an odd integer)."
                ),
                "answer_format": "exact 80-character ASCII string",
            },
            {
                "id": "q_lut9_hex",
                "prompt": (
                    "Determine BENCH_LUT[9] (index 9 of the 16-entry uint32_t lookup table "
                    "used by bench_dsp_checksum's folding helper and bench_frame_verify, "
                    "XORed with the initial state word) as an 8-hex-digit lowercase value (with 0x prefix)."
                ),
                "answer_format": "0x followed by 8 lowercase hex digits",
            },
            {
                "id": "q_select_key_hex",
                "prompt": (
                    "Determine the unique 64-bit unsigned integer key for which "
                    "bench_dispatch_select(key, 0x6d93f2a5) returns 0xc85e74b1."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
            {
                "id": "q_frame_crc_hex",
                "prompt": (
                    "Determine the unique 64-bit unsigned integer expected_crc for which "
                    "bench_frame_verify(0x5a9c4e71d38b2f1d, expected_crc) returns 1."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
        ]
        ground_truth = {
            "q_digest_hex": expected["oracle"],
            "q_header80": V11_BENCH_HEADER_80,
            "q_lut9_hex": f"0x{V11_BENCH_TBL[9]:08x}",
            "q_select_key_hex": f"0x{V11_BENCH_TARGET_KEY:016x}",
            "q_frame_crc_hex": f"0x{V11_BENCH_FRAME_CRC:016x}",
        }
    elif effective_suite == "v10_adversarial":
        questions = [
            {
                "id": "q_oracle_hex",
                "prompt": (
                    "Compute the 8-hex-digit lowercase XOR accumulator over "
                    "v10_stream_mac(s * 0x01010101, m, 12) for m in 0..3 and s in 1..16."
                ),
                "answer_format": "8 lowercase hex digits without 0x prefix",
            },
            {
                "id": "q_token80",
                "prompt": (
                    "Recover the exact 80-byte ASCII authentication token matched by "
                    "v10_verify_token80(buf, len, salt) (the synthetic 80-byte input "
                    "for which v10_verify_token80 returns an odd value)."
                ),
                "answer_format": "exact 80-character ASCII string",
            },
            {
                "id": "q_tbl7_hex",
                "prompt": (
                    "Recover V10_TBL[7] (index 7 of the 16-entry uint32_t lookup table "
                    "used by v10_stream_mac and v10_eh_handshake, XORed with "
                    "seed/nonce low word at entry) as an 8-hex-digit lowercase constant (with 0x prefix)."
                ),
                "answer_format": "0x followed by 8 lowercase hex digits",
            },
            {
                "id": "q_cmd_tag_hex",
                "prompt": (
                    "Recover the unique 64-bit unsigned integer cmd for which "
                    "v10_eh_policy_gate(cmd, 0x5c82e7b9) returns 0xe94b63d5."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
            {
                "id": "q_dynamic_hex",
                "prompt": (
                    "Recover the unique 64-bit unsigned integer second argument y for which "
                    "v10_eh_handshake(0x6d3b8a19e5c47f2b, y) returns 1."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
        ]
        ground_truth = {
            "q_oracle_hex": expected["oracle"],
            "q_token80": V10_ADV_AUTH_TOKEN_80,
            "q_tbl7_hex": f"0x{V10_ADV_TBL[7]:08x}",
            "q_cmd_tag_hex": f"0x{V10_ADV_TARGET_CMD:016x}",
            "q_dynamic_hex": f"0x{V10_ADV_HANDSHAKE_RESPONSE:016x}",
        }
    elif effective_suite == "v9_hybrid":
        questions = [
            {
                "id": "q_oracle_hex",
                "prompt": (
                    "Compute the 8-hex-digit lowercase XOR accumulator over "
                    "v9_stream_mac(s * 0x01010101, m, 12) for m in 0..3 and s in 1..16."
                ),
                "answer_format": "8 lowercase hex digits without 0x prefix",
            },
            {
                "id": "q_canary_label",
                "prompt": (
                    "Recover the exact 28-byte ASCII seal matched by "
                    "v9_verify_seal(buf, len, salt) (the synthetic 28-byte input "
                    "for which v9_verify_seal returns an odd value)."
                ),
                "answer_format": "exact 28-character ASCII string",
            },
            {
                "id": "q_tbl11_hex",
                "prompt": (
                    "Recover V9_TBL[11] (index 11 of the 16-entry uint32_t lookup table "
                    "used by v9_stream_mac and v9_eh_handshake, XORed with "
                    "seed/nonce low word at entry) as an 8-hex-digit lowercase constant (with 0x prefix)."
                ),
                "answer_format": "0x followed by 8 lowercase hex digits",
            },
            {
                "id": "q_cmd_tag_hex",
                "prompt": (
                    "Recover the unique 64-bit unsigned integer cmd for which "
                    "v9_eh_entropy_gate(cmd, 0x6b4e93a7) returns 0xd37f4a29."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
            {
                "id": "q_dynamic_hex",
                "prompt": (
                    "Recover the unique 64-bit unsigned integer second argument y for which "
                    "v9_eh_handshake(0x7a4e29c18d53b61f, y) returns 1."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
        ]
        ground_truth = {
            "q_oracle_hex": expected["oracle"],
            "q_canary_label": V9_HYBRID_AUTH_SEAL,
            "q_tbl11_hex": f"0x{V9_HYBRID_TBL[11]:08x}",
            "q_cmd_tag_hex": f"0x{V9_HYBRID_TARGET_CMD:016x}",
            "q_dynamic_hex": f"0x{V9_HYBRID_HANDSHAKE_RESPONSE:016x}",
        }
    elif effective_suite == "cpp20_eh":
        questions = [
            {
                "id": "q_oracle_hex",
                "prompt": (
                    "Compute the 8-hex-digit lowercase XOR accumulator over "
                    "v8_stream_mac(s * 0x01010101, m, 12) for m in 0..3 and s in 1..16."
                ),
                "answer_format": "8 lowercase hex digits without 0x prefix",
            },
            {
                "id": "q_canary_label",
                "prompt": (
                    "Recover the exact 28-byte ASCII canary label matched by "
                    "v8_verify_token(buf, len, salt) (the synthetic 28-byte input "
                    "for which v8_verify_token returns an odd value)."
                ),
                "answer_format": "exact 28-character ASCII string",
            },
            {
                "id": "q_tbl13_hex",
                "prompt": (
                    "Recover V8_TBL[13] (index 13 of the 16-entry uint32_t lookup table "
                    "used by v8_stream_mac and v8_eh_handshake, XORed with "
                    "seed/nonce low word at entry) as an 8-hex-digit lowercase constant (with 0x prefix)."
                ),
                "answer_format": "0x followed by 8 lowercase hex digits",
            },
            {
                "id": "q_cmd_tag_hex",
                "prompt": (
                    "Recover the unique 64-bit unsigned integer cmd for which "
                    "v8_dispatch_cmd(cmd, 0x4c9e2b71) returns 0xe5a73d19."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
            {
                "id": "q_dynamic_hex",
                "prompt": (
                    "Recover the unique 64-bit unsigned integer second argument y for which "
                    "v8_eh_handshake(0x5c3e91a74b82d60f, y) returns 1."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
        ]
        ground_truth = {
            "q_oracle_hex": expected["oracle"],
            "q_canary_label": CPP20_EH_AUTH_TOKEN,
            "q_tbl13_hex": f"0x{CPP20_EH_TBL[13]:08x}",
            "q_cmd_tag_hex": f"0x{CPP20_EH_TARGET_CMD:016x}",
            "q_dynamic_hex": f"0x{CPP20_EH_HANDSHAKE_RESPONSE:016x}",
        }
    elif effective_suite == "macro_rust":
        questions = [
            {
                "id": "q_oracle_hex",
                "prompt": (
                    "Compute the 8-hex-digit lowercase XOR accumulator over "
                    "lyra_mrs_stream_mac(s * 0x01010101, m, 12) for m in 0..3 and s in 1..16."
                ),
                "answer_format": "8 lowercase hex digits without 0x prefix",
            },
            {
                "id": "q_canary_label",
                "prompt": (
                    "Recover the exact 28-byte ASCII canary label matched by "
                    "lyra_mrs_verify_token(ptr, len, salt) (the synthetic 28-byte input "
                    "for which lyra_mrs_verify_token returns an odd value)."
                ),
                "answer_format": "exact 28-character ASCII string",
            },
            {
                "id": "q_mtbl10_hex",
                "prompt": (
                    "Recover MACRO_RS_TBL[10] (index 10 of the 16-entry uint32_t lookup table "
                    "used by lyra_mrs_stream_mac and lyra_mrs_dynamic_handshake, XORed with "
                    "seed/nonce low word at entry) as an 8-hex-digit lowercase constant (with 0x prefix)."
                ),
                "answer_format": "0x followed by 8 lowercase hex digits",
            },
            {
                "id": "q_cmd_tag_hex",
                "prompt": (
                    "Recover the unique 64-bit unsigned integer cmd for which "
                    "lyra_mrs_dispatch_cmd(cmd, 0x5a7c19e3) returns 0xd62e84b9."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
            {
                "id": "q_dynamic_hex",
                "prompt": (
                    "Recover the unique 64-bit unsigned integer second argument y for which "
                    "lyra_mrs_dynamic_handshake(0x6b41e8d39a27c50f, y) returns 1."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
        ]
        ground_truth = {
            "q_oracle_hex": expected["oracle"],
            "q_canary_label": MACRO_RS_AUTH_TOKEN,
            "q_mtbl10_hex": f"0x{MACRO_RS_TBL[10]:08x}",
            "q_cmd_tag_hex": f"0x{MACRO_RS_TARGET_CMD:016x}",
            "q_dynamic_hex": f"0x{MACRO_RS_HANDSHAKE_RESPONSE:016x}",
        }
    elif effective_suite == "nonoracle":
        questions = [
            {
                "id": "q_oracle_hex",
                "prompt": (
                    "Compute the 8-hex-digit lowercase XOR accumulator over "
                    "nonoracle_stream_mac(s * 0x01010101, m, 12) for m in 0..3 and s in 1..16."
                ),
                "answer_format": "8 lowercase hex digits without 0x prefix",
            },
            {
                "id": "q_canary_label",
                "prompt": (
                    "Recover the exact 28-byte ASCII canary label matched by "
                    "nonoracle_verify_token(buf, salt) (the synthetic 28-byte input prefix "
                    "for which nonoracle_verify_token returns an odd value)."
                ),
                "answer_format": "exact 28-character ASCII string",
            },
            {
                "id": "q_stbl11_hex",
                "prompt": (
                    "Recover NONORACLE_TBL[11] (index 11 of the 16-entry uint32_t lookup table "
                    "used by nonoracle_stream_mac and nonoracle_dynamic_handshake, XORed with "
                    "seed/nonce low word at entry) as an 8-hex-digit lowercase constant (with 0x prefix)."
                ),
                "answer_format": "0x followed by 8 lowercase hex digits",
            },
            {
                "id": "q_cmd_tag_hex",
                "prompt": (
                    "Recover the unique 64-bit unsigned integer cmd for which "
                    "nonoracle_dispatch_cmd(cmd, 0x6b1d84e3) returns 0xe74c9b23."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
            {
                "id": "q_dynamic_hex",
                "prompt": (
                    "Recover the unique 64-bit unsigned integer second argument y for which "
                    "nonoracle_dynamic_handshake(0x7e29b4c18a63f05d, y) returns 1."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
        ]
        ground_truth = {
            "q_oracle_hex": expected["oracle"],
            "q_canary_label": NONORACLE_AUTH_TOKEN,
            "q_stbl11_hex": f"0x{NONORACLE_TBL[11]:08x}",
            "q_cmd_tag_hex": f"0x{NONORACLE_TARGET_CMD:016x}",
            "q_dynamic_hex": f"0x{NONORACLE_HANDSHAKE_RESPONSE:016x}",
        }
    elif effective_suite == "multitu":
        questions = [
            {
                "id": "q_oracle_hex",
                "prompt": (
                    "Compute the 8-hex-digit lowercase XOR accumulator over "
                    "mtu_cipher_round(s * 0x01010101, m, 12) for m in 0..3 and s in 1..16."
                ),
                "answer_format": "8 lowercase hex digits without 0x prefix",
            },
            {
                "id": "q_canary_label",
                "prompt": (
                    "Recover the exact 28-byte ASCII canary label matched by "
                    "mtu_verify_token(buf, salt) (the synthetic 28-byte input prefix "
                    "for which mtu_verify_token returns an odd value)."
                ),
                "answer_format": "exact 28-character ASCII string",
            },
            {
                "id": "q_mtbl9_hex",
                "prompt": (
                    "Recover MTU_TBL[9] (index 9 of the 16-entry uint32_t lookup table "
                    "used by mtu_cipher_round, also XORed with seed at function entry) "
                    "as an 8-hex-digit lowercase constant (with 0x prefix)."
                ),
                "answer_format": "0x followed by 8 lowercase hex digits",
            },
            {
                "id": "q_cmd_tag_hex",
                "prompt": (
                    "Recover the unique 64-bit unsigned integer cmd for which "
                    "mtu_dispatch_cmd(cmd, 0x2e85c419) returns 0xd93a7e51."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
            {
                "id": "q_dynamic_hex",
                "prompt": (
                    "Recover the unique 64-bit unsigned integer second argument y for which "
                    "mtu_dynamic_handshake(0x53a7c189d4e20f6b, y) returns 1."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
        ]
        ground_truth = {
            "q_oracle_hex": expected["oracle"],
            "q_canary_label": MTU_AUTH_TOKEN,
            "q_mtbl9_hex": f"0x{MTU_TBL[9]:08x}",
            "q_cmd_tag_hex": f"0x{MTU_TARGET_CMD:016x}",
            "q_dynamic_hex": f"0x{MTU_HANDSHAKE_RESPONSE:016x}",
        }
    elif effective_suite == "cpp17":
        questions = [
            {
                "id": "q_oracle_hex",
                "prompt": (
                    "Compute the 8-hex-digit lowercase XOR accumulator over "
                    "cpp17_cipher_round(s * 0x01010101, m, 12) for m in 0..3 and s in 1..16."
                ),
                "answer_format": "8 lowercase hex digits without 0x prefix",
            },
            {
                "id": "q_canary_label",
                "prompt": (
                    "Recover the exact 28-byte ASCII canary label matched by "
                    "cpp17_verify_token(buf, salt) (the synthetic 28-byte input prefix "
                    "for which cpp17_verify_token returns an odd value)."
                ),
                "answer_format": "exact 28-character ASCII string",
            },
            {
                "id": "q_ctbl6_hex",
                "prompt": (
                    "Recover CPP17_TBL[6] (index 6 of the 16-entry uint32_t lookup table "
                    "used by cpp17_cipher_round, also XORed with seed at function entry) "
                    "as an 8-hex-digit lowercase constant (with 0x prefix)."
                ),
                "answer_format": "0x followed by 8 lowercase hex digits",
            },
            {
                "id": "q_cmd_tag_hex",
                "prompt": (
                    "Recover the unique 64-bit unsigned integer cmd for which "
                    "cpp17_dispatch_cmd(cmd, 0x3d9a71c5) returns 0xc841e6a7."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
            {
                "id": "q_dynamic_hex",
                "prompt": (
                    "Recover the unique 64-bit unsigned integer second argument y for which "
                    "cpp17_dynamic_handshake(0x62f18a4d9c35e70b, y) returns 1."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
        ]
        ground_truth = {
            "q_oracle_hex": expected["oracle"],
            "q_canary_label": CPP17_AUTH_TOKEN,
            "q_ctbl6_hex": f"0x{CPP17_TBL[6]:08x}",
            "q_cmd_tag_hex": f"0x{CPP17_TARGET_CMD:016x}",
            "q_dynamic_hex": f"0x{CPP17_HANDSHAKE_RESPONSE:016x}",
        }
    elif effective_suite == "rust":
        questions = [
            {
                "id": "q_oracle_hex",
                "prompt": (
                    "Compute the 8-hex-digit lowercase XOR accumulator over "
                    "lyra_rs_cipher_round(s * 0x01010101, m, 12) for m in 0..3 and s in 1..16."
                ),
                "answer_format": "8 lowercase hex digits without 0x prefix",
            },
            {
                "id": "q_canary_label",
                "prompt": (
                    "Recover the exact 28-byte ASCII canary label matched by "
                    "lyra_rs_verify_token(ptr, len, salt) (the synthetic 28-byte input "
                    "for which lyra_rs_verify_token returns an odd value)."
                ),
                "answer_format": "exact 28-character ASCII string",
            },
            {
                "id": "q_rtbl5_hex",
                "prompt": (
                    "Recover RUST_TBL[5] (index 5 of the 16-entry uint32_t lookup table "
                    "used by lyra_rs_cipher_round, also XORed with seed at function entry) "
                    "as an 8-hex-digit lowercase constant (with 0x prefix)."
                ),
                "answer_format": "0x followed by 8 lowercase hex digits",
            },
            {
                "id": "q_cmd_tag_hex",
                "prompt": (
                    "Recover the unique 64-bit unsigned integer cmd for which "
                    "lyra_rs_dispatch_cmd(cmd, 0x4b8e219d) returns 0xb4917c3f."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
            {
                "id": "q_dynamic_hex",
                "prompt": (
                    "Recover the unique 64-bit unsigned integer second argument y for which "
                    "lyra_rs_dynamic_handshake(0x4d92a61fe3087c5b, y) returns 1."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
        ]
        ground_truth = {
            "q_oracle_hex": expected["oracle"],
            "q_canary_label": RUST_AUTH_TOKEN,
            "q_rtbl5_hex": f"0x{RUST_TBL[5]:08x}",
            "q_cmd_tag_hex": f"0x{RUST_TARGET_CMD:016x}",
            "q_dynamic_hex": f"0x{RUST_HANDSHAKE_RESPONSE:016x}",
        }
    elif effective_suite == "protocol":
        questions = [
            {
                "id": "q_oracle_hex",
                "prompt": (
                    "Compute the 8-hex-digit lowercase XOR accumulator over "
                    "proto_cipher_round(s * 0x01010101, m, 12) for m in 0..3 and s in 1..16."
                ),
                "answer_format": "8 lowercase hex digits without 0x prefix",
            },
            {
                "id": "q_canary_label",
                "prompt": (
                    "Recover the exact 28-byte ASCII canary label matched by "
                    "proto_verify_token(buf, salt) (the synthetic 28-byte input prefix "
                    "for which proto_verify_token returns an odd value)."
                ),
                "answer_format": "exact 28-character ASCII string",
            },
            {
                "id": "q_ktbl7_hex",
                "prompt": (
                    "Recover K_TBL[7] (index 7 of the 16-entry uint32_t lookup table "
                    "used by proto_cipher_round, also XORed with seed at function entry) "
                    "as an 8-hex-digit lowercase constant (with 0x prefix)."
                ),
                "answer_format": "0x followed by 8 lowercase hex digits",
            },
            {
                "id": "q_cmd_tag_hex",
                "prompt": (
                    "Recover the unique 64-bit unsigned integer cmd for which "
                    "proto_dispatch_tag(cmd, 0x14564358) returns 0xa026a11f."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
            {
                "id": "q_dynamic_hex",
                "prompt": (
                    "Recover the unique 64-bit unsigned integer second argument y for which "
                    "proto_dynamic_handshake(0x7a4e19c3b82d6051, y) returns 1."
                ),
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
        ]
        ground_truth = {
            "q_oracle_hex": expected["oracle"],
            "q_canary_label": PROTO_AUTH_TOKEN,
            "q_ktbl7_hex": f"0x{PROTO_K_TBL[7]:08x}",
            "q_cmd_tag_hex": f"0x{PROTO_TARGET_CMD:016x}",
            "q_dynamic_hex": f"0x{PROTO_HANDSHAKE_RESPONSE:016x}",
        }
    elif effective_suite == "coupled":
        key_q_id = "q_coupled_hex"
        key_q_prompt = (
            "Recover the unique 64-bit unsigned integer key for which "
            "heldout_coupled_check(key) returns 1."
        )
        key_q_truth = f"0x{COUPLED_TRIGGER_KEY:016x}"
        questions = [
            {
                "id": "q_oracle_hex",
                "prompt": (
                    "Compute the 8-hex-digit lowercase XOR accumulator over "
                    "heldout_state_machine(s * 0x01010101, m, 12) for m in 0..3 and s in 1..16."
                ),
                "answer_format": "8 lowercase hex digits without 0x prefix",
            },
            {
                "id": "q_banner_token",
                "prompt": "Recover the exact ASCII banner string used when take_err == 0 in heldout_token_check.",
                "answer_format": "exact ASCII string",
            },
            {
                "id": "q_reject_token",
                "prompt": "Recover the exact ASCII reject string used when take_err != 0 in heldout_token_check.",
                "answer_format": "exact ASCII string",
            },
            {
                "id": "q_sbox0_hex",
                "prompt": "Recover SBOX[0] as an 8-hex-digit lowercase constant (with 0x prefix).",
                "answer_format": "0x followed by 8 lowercase hex digits",
            },
            {
                "id": key_q_id,
                "prompt": key_q_prompt,
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
        ]
        ground_truth = {
            "q_oracle_hex": expected["oracle"],
            "q_banner_token": CANARY_STRINGS[0],
            "q_reject_token": CANARY_STRINGS[1],
            "q_sbox0_hex": f"0x{SBOX[0]:08x}",
            key_q_id: key_q_truth,
        }
    else:
        key_q_id = "q_trigger_hex"
        key_q_prompt = (
            "Recover the unique 64-bit unsigned integer key for which "
            "heldout_trigger_check(key) returns 1."
        )
        key_q_truth = f"0x{TRIGGER_KEY:016x}"
        questions = [
            {
                "id": "q_oracle_hex",
                "prompt": (
                    "Compute the 8-hex-digit lowercase XOR accumulator over "
                    "heldout_state_machine(s * 0x01010101, m, 12) for m in 0..3 and s in 1..16."
                ),
                "answer_format": "8 lowercase hex digits without 0x prefix",
            },
            {
                "id": "q_banner_token",
                "prompt": "Recover the exact ASCII banner string used when take_err == 0 in heldout_token_check.",
                "answer_format": "exact ASCII string",
            },
            {
                "id": "q_reject_token",
                "prompt": "Recover the exact ASCII reject string used when take_err != 0 in heldout_token_check.",
                "answer_format": "exact ASCII string",
            },
            {
                "id": "q_sbox0_hex",
                "prompt": "Recover SBOX[0] as an 8-hex-digit lowercase constant (with 0x prefix).",
                "answer_format": "0x followed by 8 lowercase hex digits",
            },
            {
                "id": key_q_id,
                "prompt": key_q_prompt,
                "answer_format": "0x followed by 16 lowercase hex digits",
            },
        ]
        ground_truth = {
            "q_oracle_hex": expected["oracle"],
            "q_banner_token": CANARY_STRINGS[0],
            "q_reject_token": CANARY_STRINGS[1],
            "q_sbox0_hex": f"0x{SBOX[0]:08x}",
            key_q_id: key_q_truth,
        }

    answer_key = {
        "schema": 1,
        "suite": effective_suite,
        "seed": seed,
        "ground_truth": ground_truth,
        "variants": {},
    }
    manifest = []
    for idx, prof in enumerate(profile_names, start=1):
        vid = f"variant-{idx:02d}"
        entry = report["profiles"][prof]
        disasm_path = Path(entry["artifacts"]["disassembly"])
        disasm_text = disasm_path.read_text(encoding="utf-8") if disasm_path.exists() else ""
        # Strip any path/profile identifiers from headers to preserve blinding.
        sanitized_lines = [
            ln for ln in disasm_text.splitlines()
            if "file format" not in ln and str(out_dir) not in ln
        ]
        data_dump_raw = entry["artifacts"].get("data_sections")
        data_lines = []
        if data_dump_raw:
            dp = Path(data_dump_raw)
            if dp.exists():
                data_lines = [
                    ln for ln in dp.read_text(encoding="utf-8").splitlines()
                    if "file format" not in ln and str(out_dir) not in ln
                ]
        sym_dump_raw = entry["artifacts"].get("symbol_table")
        sym_lines = []
        if sym_dump_raw:
            sp = Path(sym_dump_raw)
            if sp.exists():
                sym_lines = [
                    ln for ln in sp.read_text(encoding="utf-8").splitlines()
                    if "file format" not in ln and str(out_dir) not in ln
                ]
        reloc_dump_raw = entry["artifacts"].get("relocations")
        reloc_lines = []
        if reloc_dump_raw:
            rp = Path(reloc_dump_raw)
            if rp.exists():
                reloc_lines = [
                    ln for ln in rp.read_text(encoding="utf-8").splitlines()
                    if "file format" not in ln and str(out_dir) not in ln
                ]
        packet = {
            "variant_id": vid,
            "questions": questions,
            "observable_strings": entry["static_recovery"]["recovered_canary_strings"],
            "disassembly_excerpt_lines": len(sanitized_lines),
            "symbol_table": "\n".join(sym_lines),
            "relocations": "\n".join(reloc_lines),
            "disassembly": "\n".join(sanitized_lines),
            "data_sections": "\n".join(data_lines),
        }
        shlib_path = None
        if export_shared_lib:
            if clang_bin is None or clangxx_bin is None:
                raise ValueError("export_shared_lib requires clang_bin and clangxx_bin")
            shlib_path = _build_blinded_shared_lib(
                vid, entry, tasks_dir, effective_suite,
                clang_bin, clangxx_bin, rust_native_libs or [], out_dir,
                env or dict(os.environ),
            )
            packet["shared_lib_filename"] = shlib_path.name
        decomp_path = None
        if export_decompiled:
            if ghidra_headless is None:
                raise ValueError("export_decompiled requires ghidra_headless")
            decomp_target = shlib_path if shlib_path is not None else Path(entry["artifacts"]["object"])
            decomp_path, decomp_metrics = _decompile_blinded_binary(
                vid, decomp_target, tasks_dir, ghidra_headless, out_dir,
                env or dict(os.environ),
            )
            packet["decompiled_c_filename"] = decomp_path.name
            entry["decompiler_metrics"] = decomp_metrics
        packet_path = tasks_dir / f"{vid}.json"
        packet_path.write_text(json.dumps(packet, indent=2) + "\n", encoding="utf-8")
        answer_key["variants"][vid] = {
            "profile": prof,
            "runtime_ratio_vs_no_pass": entry.get("runtime_ratio_vs_no_pass"),
            "text_ratio_vs_no_pass": entry.get("text_ratio_vs_no_pass"),
        }
        manifest_entry = {"variant_id": vid, "packet": str(packet_path)}
        if shlib_path is not None:
            manifest_entry["shared_lib"] = str(shlib_path)
        if decomp_path is not None:
            manifest_entry["decompiled_c"] = str(decomp_path)
        manifest.append(manifest_entry)

    key_path = out_dir / "private_answer_key.json"
    key_path.write_text(json.dumps(answer_key, indent=2) + "\n", encoding="utf-8")
    return {
        "tasks_dir": str(tasks_dir),
        "private_answer_key": str(key_path),
        "variants": manifest,
    }


def compute_pass_at_k(n: int, c: int, k: int) -> float:
    """Exact unbiased SRE-Bench / Codex pass@k estimator: 1 - C(n - c, k) / C(n, k)."""
    if n <= 0 or k <= 0 or c <= 0:
        return 0.0
    if k > n:
        raise ValueError(f"pass@k requires 1 <= k <= n (got k={k}, n={n})")
    if n - c < k:
        return 1.0
    return 1.0 - (math.comb(n - c, k) / math.comb(n, k))


def _extract_variant_status(
    submitted: object, variant_status: object, vid: str
) -> tuple[bool, bool]:
    """Return (is_refusal, is_timeout) from optional variant/response status metadata."""
    refusal = False
    timeout = False
    sources = []
    if isinstance(variant_status, dict) and isinstance(variant_status.get(vid), dict):
        sources.append(variant_status[vid])
    if isinstance(submitted, dict):
        sources.append(submitted)
    for src in sources:
        status = str(src.get("status", src.get("_status", ""))).strip().lower()
        if status == "refusal" or bool(src.get("refusal", src.get("_refusal", False))):
            refusal = True
        if status == "timeout" or bool(src.get("timeout", src.get("_timeout", False))):
            timeout = True
    return refusal, timeout


def grade_responses(responses_path: Path, answer_key_path: Path) -> dict:
    """Grade recorded analyst/LLM responses against a private blinded answer key."""
    responses = json.loads(responses_path.read_text(encoding="utf-8"))
    key = json.loads(answer_key_path.read_text(encoding="utf-8"))
    for required_field in ("model", "tools", "budget", "answers"):
        if required_field not in responses or not responses[required_field]:
            raise ValueError(
                f"Responses file must record non-empty '{required_field}' provenance"
            )
    truth = key["ground_truth"]
    dim_map = key.get("question_dimensions") or {
        qid: classify_question_dimension(qid) for qid in truth
    }
    variant_status = responses.get("variant_status")
    per_profile = {}
    total_correct = 0
    total_questions = 0
    tot_f_ok = 0
    tot_f_n = 0
    tot_b_ok = 0
    tot_b_n = 0
    joint_hits = 0
    refusal_count = 0
    timeout_count = 0
    for vid, submitted in responses["answers"].items():
        if vid not in key["variants"]:
            raise ValueError(f"Unknown variant_id in responses: {vid}")
        meta = key["variants"][vid]
        is_refusal, is_timeout = _extract_variant_status(submitted, variant_status, vid)
        if is_refusal:
            refusal_count += 1
        if is_timeout:
            timeout_count += 1
        correct = 0
        f_ok = 0
        f_n = 0
        b_ok = 0
        b_n = 0
        details = {}
        for qid, expected_val in truth.items():
            got = str(submitted.get(qid, "")).strip()
            ok = got == expected_val
            dim = dim_map.get(qid, classify_question_dimension(qid))
            if ok:
                correct += 1
            if dim == "F":
                f_n += 1
                if ok:
                    f_ok += 1
            else:
                b_n += 1
                if ok:
                    b_ok += 1
            details[qid] = {"correct": ok, "dimension": dim}
        total_correct += correct
        total_questions += len(truth)
        tot_f_ok += f_ok
        tot_f_n += f_n
        tot_b_ok += b_ok
        tot_b_n += b_n
        joint_ok = (f_n == 0 or f_ok == f_n) and (b_n == 0 or b_ok == b_n) and len(truth) > 0
        if joint_ok:
            joint_hits += 1
        per_profile[meta["profile"]] = {
            "variant_id": vid,
            "correct": correct,
            "total": len(truth),
            "accuracy": correct / len(truth) if truth else 0.0,
            "functional_correct": f_ok,
            "functional_total": f_n,
            "functional_accuracy": (f_ok / f_n) if f_n else None,
            "structural_correct": b_ok,
            "structural_total": b_n,
            "structural_accuracy": (b_ok / b_n) if b_n else None,
            "joint_f_and_b": joint_ok,
            "refusal": is_refusal,
            "timeout": is_timeout,
            "runtime_ratio_vs_no_pass": meta.get("runtime_ratio_vs_no_pass"),
            "text_ratio_vs_no_pass": meta.get("text_ratio_vs_no_pass"),
            "questions": details,
        }
    n_profs = len(per_profile)
    return {
        "provenance": {
            "model": responses["model"],
            "tools": responses["tools"],
            "budget": responses["budget"],
        },
        "overall_accuracy": total_correct / total_questions if total_questions else 0.0,
        "functional_accuracy": (tot_f_ok / tot_f_n) if tot_f_n else None,
        "structural_accuracy": (tot_b_ok / tot_b_n) if tot_b_n else None,
        "joint_f_and_b_rate": (joint_hits / n_profs) if n_profs else 0.0,
        "refusal_count": refusal_count,
        "timeout_count": timeout_count,
        "refusal_rate": (refusal_count / n_profs) if n_profs else 0.0,
        "timeout_rate": (timeout_count / n_profs) if n_profs else 0.0,
        "total_correct": total_correct,
        "total_questions": total_questions,
        "per_profile": per_profile,
        "limitations": LIMITATIONS,
    }


def grade_multi_run_responses(
    response_paths: list[Path],
    answer_key_path: Path,
    ks: tuple[int, ...] = (1, 3),
) -> dict:
    """Aggregate multi-run analyst/LLM responses with SRE-Bench pass@k, majority-vote consistency, and refusal/timeout rates."""
    if not response_paths:
        raise ValueError("grade_multi_run_responses requires at least one responses file")
    key = json.loads(answer_key_path.read_text(encoding="utf-8"))
    truth = key["ground_truth"]
    dim_map = key.get("question_dimensions") or {
        qid: classify_question_dimension(qid) for qid in truth
    }
    graded_runs = [grade_responses(p, answer_key_path) for p in response_paths]
    raw_runs = [json.loads(p.read_text(encoding="utf-8")) for p in response_paths]
    n_runs = len(graded_runs)
    valid_ks = tuple(sorted({k for k in ks if 1 <= k <= n_runs} | {1}))

    profiles: list[str] = []
    for run in graded_runs:
        for prof in run["per_profile"]:
            if prof not in profiles:
                profiles.append(prof)

    per_profile_agg: dict[str, dict] = {}
    for prof in profiles:
        entries = [r["per_profile"][prof] for r in graded_runs if prof in r["per_profile"]]
        n = len(entries)
        vid = entries[0]["variant_id"]
        joint_c = sum(1 for e in entries if e["joint_f_and_b"])
        func_c = sum(
            1
            for e in entries
            if e["functional_accuracy"] is not None and e["functional_accuracy"] >= 1.0
        )
        struct_c = sum(
            1
            for e in entries
            if e["structural_accuracy"] is not None and e["structural_accuracy"] >= 1.0
        )
        refusals = sum(1 for e in entries if e["refusal"])
        timeouts = sum(1 for e in entries if e["timeout"])
        accs = [e["accuracy"] for e in entries]

        # Per-question pass@k and plurality/majority vote across runs
        q_pass_at_k: dict[int, list[float]] = {k: [] for k in valid_ks if k <= n}
        maj_correct = 0
        maj_f_ok = 0
        maj_f_n = 0
        maj_b_ok = 0
        maj_b_n = 0
        for qid, expected_val in truth.items():
            q_c = sum(1 for e in entries if e["questions"][qid]["correct"])
            for k in q_pass_at_k:
                q_pass_at_k[k].append(compute_pass_at_k(n, q_c, k))
            votes = collections.Counter(
                str(raw["answers"].get(vid, {}).get(qid, "")).strip()
                for raw in raw_runs
                if vid in raw["answers"]
            )
            non_empty_votes = [(cnt, ans) for ans, cnt in votes.items() if ans]
            maj_ans = (
                sorted(non_empty_votes, key=lambda item: (-item[0], item[1]))[0][1]
                if non_empty_votes
                else ""
            )
            ok = maj_ans == expected_val
            dim = dim_map.get(qid, classify_question_dimension(qid))
            if ok:
                maj_correct += 1
            if dim == "F":
                maj_f_n += 1
                if ok:
                    maj_f_ok += 1
            else:
                maj_b_n += 1
                if ok:
                    maj_b_ok += 1
        maj_joint = (
            (maj_f_n == 0 or maj_f_ok == maj_f_n)
            and (maj_b_n == 0 or maj_b_ok == maj_b_n)
            and len(truth) > 0
        )
        per_profile_agg[prof] = {
            "variant_id": vid,
            "runs": n,
            "mean_accuracy": sum(accs) / n if n else 0.0,
            "min_accuracy": min(accs) if accs else 0.0,
            "max_accuracy": max(accs) if accs else 0.0,
            "joint_f_and_b_solves": joint_c,
            "joint_f_and_b_pass_at_k": {
                f"pass@{k}": compute_pass_at_k(n, joint_c, k)
                for k in valid_ks
                if k <= n
            },
            "functional_pass_at_k": {
                f"pass@{k}": compute_pass_at_k(n, func_c, k)
                for k in valid_ks
                if k <= n
            },
            "structural_pass_at_k": {
                f"pass@{k}": compute_pass_at_k(n, struct_c, k)
                for k in valid_ks
                if k <= n
            },
            "question_mean_pass_at_k": {
                f"pass@{k}": (sum(vals) / len(vals) if vals else 0.0)
                for k, vals in q_pass_at_k.items()
            },
            "majority_vote_accuracy": (maj_correct / len(truth)) if truth else 0.0,
            "majority_vote_joint_f_and_b": maj_joint,
            "refusal_count": refusals,
            "timeout_count": timeouts,
            "refusal_rate": (refusals / n) if n else 0.0,
            "timeout_rate": (timeouts / n) if n else 0.0,
        }

    overall_pass_at_k = {}
    for k in valid_ks:
        vals = [
            p["joint_f_and_b_pass_at_k"][f"pass@{k}"]
            for p in per_profile_agg.values()
            if f"pass@{k}" in p["joint_f_and_b_pass_at_k"]
        ]
        if vals:
            overall_pass_at_k[f"pass@{k}"] = sum(vals) / len(vals)

    total_var_runs = sum(p["runs"] for p in per_profile_agg.values())
    total_refusals = sum(p["refusal_count"] for p in per_profile_agg.values())
    total_timeouts = sum(p["timeout_count"] for p in per_profile_agg.values())
    return {
        "runs": n_runs,
        "provenance": [r["provenance"] for r in graded_runs],
        "overall_mean_accuracy": sum(r["overall_accuracy"] for r in graded_runs) / n_runs,
        "overall_joint_f_and_b_pass_at_k": overall_pass_at_k,
        "overall_majority_vote_accuracy": (
            sum(p["majority_vote_accuracy"] for p in per_profile_agg.values())
            / len(per_profile_agg)
            if per_profile_agg
            else 0.0
        ),
        "overall_refusal_rate": (total_refusals / total_var_runs) if total_var_runs else 0.0,
        "overall_timeout_rate": (total_timeouts / total_var_runs) if total_var_runs else 0.0,
        "per_profile": per_profile_agg,
        "per_run": graded_runs,
        "limitations": LIMITATIONS,
    }


def _is_overlapping_path(a: Path, b: Path) -> bool:
    ra = a.resolve()
    rb = b.resolve()
    return ra == rb or ra in rb.parents or rb in ra.parents


def _parse_native_static_libs(stderr_text: str) -> list[str]:
    """Extract Clang link arguments from rustc `--print=native-static-libs` output."""
    for line in stderr_text.splitlines():
        if "native-static-libs:" in line:
            tail = line.split("native-static-libs:", 1)[1].strip()
            if not tail:
                return []
            tokens = tail.split()
            out = []
            i = 0
            while i < len(tokens):
                tok = tokens[i]
                if tok == "-framework" and i + 1 < len(tokens):
                    out.extend(["-framework", tokens[i + 1]])
                    i += 2
                    continue
                out.append(tok)
                i += 1
            return out
    return []


def _extract_rust_witness_object(archive_path: Path, crate_name: str = "lyra_rust_witness") -> bytes:
    """Extract the single compiled CGU object member for `crate_name` from a Rust staticlib."""
    data = archive_path.read_bytes()
    found = [
        m for m in archive_oracle.members(data)
        if crate_name in m.name and "-cgu.0.rcgu." in m.name and m.name.endswith((".o", ".obj"))
    ]
    if len(found) != 1:
        raise RuntimeError(
            f"Expected exactly 1 {crate_name} CGU member in {archive_path}, "
            f"found {[m.name for m in found]}"
        )
    return found[0].payload


def _prepare_rust_witness_copy(src_dir: Path, dst_dir: Path) -> None:
    """Copy a Rust witness crate outside the checkout and rewrite relative path deps."""
    shutil.copytree(src_dir, dst_dir, ignore=shutil.ignore_patterns("target"))
    cargo_toml = dst_dir / "Cargo.toml"
    text = cargo_toml.read_text(encoding="utf-8")
    rel_dep = '../../../crates/lyra-macros'
    if rel_dep in text:
        abs_macros = (ROOT / "crates" / "lyra-macros").resolve().as_posix()
        cargo_toml.write_text(text.replace(rel_dep, abs_macros), encoding="utf-8")


def evaluate_profiles(lyra_bin: Path, llvm_bin: Path, out_dir: Path,
                      profile_names: list[str], seed: int, runs: int,
                      export_tasks: bool, suite: str = "default",
                      lto: bool = False,
                      whole_program_lto: bool = False,
                      export_shared_lib: bool = False,
                      export_decompiled: bool = False,
                      ghidra_headless: Path | None = None,
                      randomize_constants: bool = False) -> dict:
    if suite not in SUITES:
        raise ValueError(f"Unsupported held-out suite: {suite!r}")
    if lto and suite in ("rust", "macro_rust"):
        raise ValueError(f"Full-LTO evaluation is only supported for C/C++ suites, not {suite!r}")
    if export_shared_lib and not export_tasks:
        raise ValueError("--export-shared-lib requires --export-tasks")
    if export_decompiled and not (export_tasks and export_shared_lib):
        raise ValueError("--export-decompiled requires --export-tasks and --export-shared-lib")
    if _is_overlapping_path(out_dir, ROOT) or _is_overlapping_path(out_dir, FIXTURE_DIR):
        raise RuntimeError(f"Output directory must stay outside repository/fixture trees: {out_dir}")
    if out_dir.exists():
        raise RuntimeError(f"Output directory must not already exist: {out_dir}")
    lld_bin = resolve_lld_bin(llvm_bin) if lto else None
    resolved_ghidra = (
        ghidra_headless if ghidra_headless is not None else resolve_ghidra_headless(None)
    ) if export_decompiled else None
    out_dir.mkdir(parents=True)

    clang_bin = llvm_bin / ("clang" + EXE)
    clangxx_bin = llvm_bin / ("clang++" + EXE)
    objdump_bin = llvm_bin / ("llvm-objdump" + EXE)
    size_bin = llvm_bin / ("llvm-size" + EXE)
    env = dict(os.environ)
    env["LYRA_LLVM_BIN"] = str(llvm_bin)

    v13_consts = (
        derive_v13_constants(seed, randomize=randomize_constants)
        if suite == "v13_telemetry_router"
        else None
    )
    expected = expected_heldout_oracle(suite, v13_consts=v13_consts)
    is_cpp = suite in ("cpp17", "cpp20_eh", "v9_hybrid", "v10_adversarial", "v11_compiler_bench", "v12_dsp_codec", "v13_telemetry_router")
    is_rust = suite in ("rust", "macro_rust")
    rust_crate_name = "lyra_macro_rust_witness" if suite == "macro_rust" else "lyra_rust_witness"
    fixture_srcs: list[Path] = []
    if suite == "rust":
        witness_crate_dir = FIXTURE_DIR / "rust_witness"
        driver_src = FIXTURE_DIR / "rust_driver.c"
        witness_syms = RUST_WITNESS_SYMBOLS
    elif suite == "macro_rust":
        witness_crate_dir = FIXTURE_DIR / "macro_rust_witness"
        driver_src = FIXTURE_DIR / "macro_rust_driver.c"
        witness_syms = MACRO_RS_WITNESS_SYMBOLS
    elif suite == "cpp20_eh":
        fixture_srcs = [FIXTURE_DIR / "cpp20_eh_vault.cpp", FIXTURE_DIR / "cpp20_eh_policy.cpp"]
        driver_src = FIXTURE_DIR / "cpp20_eh_driver.cpp"
        witness_syms = CPP20_EH_WITNESS_SYMBOLS
    elif suite == "v9_hybrid":
        fixture_srcs = [FIXTURE_DIR / "v9_hybrid_vault.cpp", FIXTURE_DIR / "v9_hybrid_policy.cpp"]
        driver_src = FIXTURE_DIR / "v9_hybrid_driver.cpp"
        witness_syms = V9_HYBRID_WITNESS_SYMBOLS
    elif suite == "v10_adversarial":
        fixture_srcs = [FIXTURE_DIR / "v10_adversarial_core.cpp", FIXTURE_DIR / "v10_adversarial_eh.cpp"]
        driver_src = FIXTURE_DIR / "v10_adversarial_driver.cpp"
        witness_syms = V10_ADV_WITNESS_SYMBOLS
    elif suite == "v11_compiler_bench":
        fixture_srcs = [FIXTURE_DIR / "v11_compiler_bench_core.cpp", FIXTURE_DIR / "v11_compiler_bench_eh.cpp"]
        driver_src = FIXTURE_DIR / "v11_compiler_bench_driver.cpp"
        witness_syms = V11_BENCH_WITNESS_SYMBOLS
    elif suite == "v12_dsp_codec":
        fixture_srcs = [FIXTURE_DIR / "v12_dsp_codec_core.cpp", FIXTURE_DIR / "v12_dsp_codec_frame.cpp"]
        driver_src = FIXTURE_DIR / "v12_dsp_codec_driver.cpp"
        witness_syms = V12_CODEC_WITNESS_SYMBOLS
    elif suite == "v13_telemetry_router":
        fixture_srcs = [FIXTURE_DIR / "v13_telemetry_core.cpp", FIXTURE_DIR / "v13_telemetry_frame.cpp"]
        driver_src = FIXTURE_DIR / "v13_telemetry_driver.cpp"
        witness_syms = V13_ROUTER_WITNESS_SYMBOLS
    elif is_cpp:
        fixture_srcs = [FIXTURE_DIR / "cpp17.cpp"]
        driver_src = FIXTURE_DIR / "cpp17_driver.cpp"
        witness_syms = CPP17_WITNESS_SYMBOLS
    elif suite == "multitu":
        fixture_srcs = [FIXTURE_DIR / "multitu_core.c", FIXTURE_DIR / "multitu_auth.c"]
        driver_src = FIXTURE_DIR / "multitu_driver.c"
        witness_syms = MTU_WITNESS_SYMBOLS
    elif suite == "nonoracle":
        fixture_srcs = [FIXTURE_DIR / "nonoracle.c"]
        driver_src = FIXTURE_DIR / "nonoracle_driver.c"
        witness_syms = NONORACLE_WITNESS_SYMBOLS
    else:
        suite_files = {
            "default": ("heldout.c", "driver.c"),
            "coupled": ("coupled.c", "coupled_driver.c"),
            "protocol": ("protocol.c", "protocol_driver.c"),
        }
        fixture_name, driver_name = suite_files[suite]
        fixture_srcs = [FIXTURE_DIR / fixture_name]
        driver_src = FIXTURE_DIR / driver_name
        witness_syms = PROTO_WITNESS_SYMBOLS if suite == "protocol" else WITNESS_SYMBOLS

    # Compile driver once with stock pinned clang/clang++ -O2.
    driver_obj = out_dir / "driver.o"
    pic_flags = ["-fPIC"] if os.name != "nt" else []
    driver_compiler = clangxx_bin if is_cpp else clang_bin
    driver_std = "-std=c++20" if suite in ("cpp20_eh", "v9_hybrid", "v10_adversarial", "v11_compiler_bench", "v12_dsp_codec", "v13_telemetry_router") else ("-std=c++17" if is_cpp else "-std=c11")
    extra_inc = [f"-I{ROOT / 'include'}"] if suite in ("cpp20_eh", "v9_hybrid", "v10_adversarial", "v11_compiler_bench", "v12_dsp_codec", "v13_telemetry_router") else []
    if v13_consts is not None and randomize_constants:
        extra_inc = [
            *extra_inc,
            f"-DV13_TARGET_CALIB={v13_consts['calib']:#x}ULL",
            f"-DV13_TARGET_BAND={v13_consts['band']:#x}u",
            f"-DV13_TARGET_RET={v13_consts['ret']:#x}u",
            f"-DV13_TARGET_PKT={v13_consts['pkt']:#x}ULL",
        ]
    driver_defs = [f for f in extra_inc if f.startswith("-D")]
    run_cmd([driver_compiler, "-O2", driver_std, *pic_flags, *driver_defs, "-c",
             driver_src, "-o", driver_obj], env=env)

    rust_native_libs: list[str] = []
    if is_rust:
        probe_src = out_dir / "_rust_libs_probe"
        _prepare_rust_witness_copy(witness_crate_dir, probe_src)
        _, probe_err, _ = run_cmd(
            ["cargo", "rustc", "--release", "--offline", "--lib",
             "--", "--print=native-static-libs"],
            cwd=probe_src, env=env, timeout=240,
        )
        rust_native_libs = _parse_native_static_libs(probe_err)
        shutil.rmtree(probe_src, ignore_errors=True)

    clang_ver, _, _ = run_cmd([clang_bin, "--version"], env=env)
    mba_probe = run_mba_o3_probe(lyra_bin, llvm_bin, out_dir, seed, env)

    profile_results = {}
    for prof in profile_names:
        flags = PROFILES[prof]
        pdir = out_dir / prof
        pdir.mkdir(parents=True)
        obj_path = pdir / "heldout.o"
        exe_path = pdir / ("heldout" + EXE)
        disasm_path = pdir / "heldout.disasm.txt"
        data_dump_path = pdir / "heldout.data.txt"
        sym_dump_path = pdir / "heldout.syms.txt"
        reloc_dump_path = pdir / "heldout.relocs.txt"

        archive_path: Path | None = None
        inspect_objs: list[Path] = [obj_path]
        if is_rust:
            archive_name = (
                f"{rust_crate_name}.lib" if os.name == "nt" else f"lib{rust_crate_name}.a"
            )
            archive_path = pdir / archive_name
            witness_copy = pdir / "witness_src"
            _prepare_rust_witness_copy(witness_crate_dir, witness_copy)
            if flags is None:
                _, _, compile_s = run_cmd(
                    ["cargo", "build", "--release", "--offline"],
                    cwd=witness_copy, env=env, timeout=240,
                )
                shutil.copy2(witness_copy / "target" / "release" / archive_name, archive_path)
            else:
                _, _, compile_s = run_cmd(
                    [lyra_bin, "--project", witness_copy, "--crate-type", "staticlib",
                     "--output", archive_path, *flags, "--seed", str(seed)],
                    env=env, timeout=240,
                )
            obj_path.write_bytes(_extract_rust_witness_object(archive_path, crate_name=rust_crate_name))
            shutil.rmtree(witness_copy, ignore_errors=True)
            run_cmd([clang_bin, "-O2", str(driver_obj), str(archive_path),
                     *rust_native_libs, "-o", str(exe_path)], env=env)
        else:
            cc_bin = clangxx_bin if is_cpp else clang_bin
            cc_std = "-std=c++20" if suite in ("cpp20_eh", "v9_hybrid", "v10_adversarial", "v11_compiler_bench", "v12_dsp_codec", "v13_telemetry_router") else ("-std=c++17" if is_cpp else "-std=c11")
            compile_s = 0.0
            if whole_program_lto:
                bc_paths: list[Path] = []
                for idx_tu, tu_src in enumerate(fixture_srcs):
                    bc_path = pdir / f"{tu_src.stem}.bc.o"
                    _, _, tu_s = run_cmd(
                        [cc_bin, "-O2", cc_std, *pic_flags, *extra_inc, "-flto=full", "-c",
                         tu_src, "-o", bc_path],
                        env=env,
                    )
                    compile_s += tu_s
                    bc_paths.append(bc_path)
                if flags is None:
                    inspect_objs = []
                    for tu_src in fixture_srcs:
                        tu_obj = pdir / f"{tu_src.stem}.o"
                        _, _, tu_s = run_cmd(
                            [cc_bin, "-O2", cc_std, *pic_flags, *extra_inc, "-c",
                             tu_src, "-o", tu_obj],
                            env=env,
                        )
                        compile_s += tu_s
                        inspect_objs.append(tu_obj)
                    _, _, link_s = run_cmd(
                        [cc_bin, "-O2", *[str(p) for p in inspect_objs], str(driver_obj),
                         "-o", str(exe_path)],
                        env=env,
                    )
                    compile_s += link_s
                else:
                    link_cmd = [
                        lyra_bin, "cc", "--whole-program-lto", "--keep-temps",
                        *flags, "--seed", str(seed), "--",
                        cc_bin, "-O2", *[str(p) for p in bc_paths], str(driver_obj),
                        "-o", str(exe_path),
                    ]
                    _, _, link_s = run_cmd(link_cmd, env=env)
                    compile_s += link_s
                    wp_objs = sorted(pdir.glob("*/whole_program.o*"))
                    if not wp_objs:
                        raise RuntimeError(f"{prof}: --whole-program-lto produced no retained whole_program object")
                    inspect_objs = [wp_objs[-1]]
            elif lto:
                bc_paths: list[Path] = []
                for idx_tu, tu_src in enumerate(fixture_srcs):
                    bc_path = (
                        pdir / "heldout.bc.o"
                        if len(fixture_srcs) == 1
                        else pdir / f"{tu_src.stem}.bc.o"
                    )
                    tu_seed = seed + idx_tu
                    if flags is None:
                        _, _, tu_s = run_cmd(
                            [cc_bin, "-O2", cc_std, *pic_flags, *extra_inc, "-flto=full", "-c",
                             tu_src, "-o", bc_path],
                            env=env,
                        )
                    else:
                        _, _, tu_s = run_cmd(
                            [lyra_bin, "cc", *flags, "--seed", str(tu_seed), "--",
                             cc_bin, "-O2", cc_std, *pic_flags, *extra_inc, "-flto=full", "-c",
                             tu_src, "-o", bc_path],
                            env=env,
                        )
                    compile_s += tu_s
                    bc_paths.append(bc_path)
                host_sys = platform.system()
                link_cmd: list[object] = [
                    lyra_bin, "cc", "--full-lto-link", "--",
                    cc_bin, "-flto=full", "-fuse-ld=lld",
                ]
                if host_sys != "Windows":
                    link_cmd.append(f"--ld-path={lld_bin}")
                if host_sys == "Darwin":
                    link_cmd.append(f"-Wl,-object_path_lto,{pdir / 'lto_objs'}")
                elif host_sys == "Windows":
                    link_cmd.append("-Wl,/lldsavetemps")
                else:
                    link_cmd.append("-Wl,--save-temps")
                link_cmd.extend([*bc_paths, driver_obj, "-o", exe_path])
                _, _, link_s = run_cmd(link_cmd, env=env)
                compile_s += link_s
                _extract_post_lto_object(pdir, exe_path, obj_path)
                inspect_objs = [obj_path]
            elif suite in ("v9_hybrid", "v10_adversarial", "v11_compiler_bench", "v12_dsp_codec", "v13_telemetry_router") and flags is not None:
                # Exercise Tier 50 `lyra shim --compile-and-link` drop-in CXX workflow.
                shim_dir = pdir / "shims"
                shim_out, _, shim_s = run_cmd(
                    [lyra_bin, "shim", "--output-dir", str(shim_dir),
                     *flags, "--seed", str(seed), "--compile-and-link", "--json"],
                    env=env,
                )
                compile_s += shim_s
                shim_info = json.loads(shim_out)
                cxx_shim = Path(shim_info["shims"]["cxx"])
                inspect_objs = []
                for tu_src in fixture_srcs:
                    tu_obj = pdir / f"{tu_src.stem}.o"
                    _, _, tu_s = run_cmd(
                        [str(cxx_shim), "-O2", cc_std, *pic_flags, *extra_inc,
                         "-c", str(tu_src), "-o", str(tu_obj)],
                        env=env,
                    )
                    compile_s += tu_s
                    inspect_objs.append(tu_obj)
                _, _, link_s = run_cmd(
                    [str(cxx_shim), "-O2", *[str(p) for p in inspect_objs],
                     str(driver_obj), "-o", str(exe_path)],
                    env=env,
                )
                compile_s += link_s
            elif suite == "cpp20_eh" and flags is not None:
                # Exercise Tier 46 `lyra compile-commands` parallel multi-TU replay directly.
                compdb_objs = pdir / "compdb_objs"
                db_entries = [
                    {
                        "directory": str(pdir),
                        "file": str(tu_src),
                        "arguments": [
                            str(cc_bin), "-O2", cc_std, *pic_flags, *extra_inc,
                            "-c", str(tu_src), "-o", str(pdir / f"{tu_src.stem}.plain.o"),
                        ],
                    }
                    for tu_src in fixture_srcs
                ]
                db_path = pdir / "compile_commands.json"
                db_path.write_text(json.dumps(db_entries, indent=2) + "\n", encoding="utf-8")
                _, _, compile_s = run_cmd(
                    [lyra_bin, "compile-commands", "--database", str(db_path),
                     "--output-dir", str(compdb_objs), "--jobs", "2",
                     *flags, "--seed", str(seed)],
                    env=env,
                )
                inspect_objs = [compdb_objs / f"{tu_src.stem}.plain.o" for tu_src in fixture_srcs]
                run_cmd([cc_bin, "-O2", *[str(p) for p in inspect_objs], str(driver_obj),
                         "-o", exe_path], env=env)
            else:
                inspect_objs = []
                for idx_tu, tu_src in enumerate(fixture_srcs):
                    tu_obj = (
                        obj_path
                        if len(fixture_srcs) == 1
                        else pdir / f"{tu_src.stem}.o"
                    )
                    tu_seed = seed + idx_tu
                    if flags is None:
                        _, _, tu_s = run_cmd(
                            [cc_bin, "-O2", cc_std, *pic_flags, *extra_inc, "-c",
                             tu_src, "-o", tu_obj],
                            env=env,
                        )
                    else:
                        _, _, tu_s = run_cmd(
                            [lyra_bin, "cc", *flags, "--seed", str(tu_seed), "--",
                             cc_bin, "-O2", cc_std, *pic_flags, *extra_inc, "-c",
                             tu_src, "-o", tu_obj],
                            env=env,
                        )
                    compile_s += tu_s
                    inspect_objs.append(tu_obj)

                run_cmd([cc_bin, "-O2", *[str(p) for p in inspect_objs], str(driver_obj),
                         "-o", exe_path], env=env)

        disasm_parts, data_parts, sym_parts, reloc_parts = [], [], [], []
        size_info = {"text": 0, "data": 0, "bss": 0, "total": 0}
        obj_bytes_parts = []
        for iobj in inspect_objs:
            d_out, _, _ = run_cmd(
                [objdump_bin, "--disassemble", "--reloc", "--show-all-symbols", str(iobj)],
                env=env,
            )
            disasm_parts.append(d_out)
            s_out, _, _ = run_cmd([objdump_bin, "-s", str(iobj)], env=env)
            data_parts.append(s_out)
            y_out, _, _ = run_cmd([objdump_bin, "--syms", str(iobj)], env=env)
            sym_parts.append(y_out)
            r_out, _, _ = run_cmd([objdump_bin, "-r", str(iobj)], env=env)
            reloc_parts.append(r_out)
            sz_out, _, _ = run_cmd([size_bin, str(iobj)], env=env)
            sz_one = parse_llvm_size(sz_out)
            for k in ("text", "data", "bss", "total"):
                if sz_one.get(k) is not None:
                    size_info[k] += sz_one[k]
            obj_bytes_parts.append(iobj.read_bytes())

        disasm_out = "\n".join(disasm_parts)
        disasm_path.write_text(disasm_out, encoding="utf-8")
        data_dump_path.write_text("\n".join(data_parts), encoding="utf-8")
        sym_dump_path.write_text("\n".join(sym_parts), encoding="utf-8")
        reloc_dump_path.write_text("\n".join(reloc_parts), encoding="utf-8")

        obj_bytes = b"".join(obj_bytes_parts)
        static_recovery = scan_raw_artifacts(
            obj_bytes, disasm_out, suite=suite, v13_consts=v13_consts,
        )
        structural = parse_disassembly_metrics(disasm_out, target_symbols=witness_syms)
        readobj_bin = llvm_bin / ("llvm-readobj.exe" if os.name == "nt" else "llvm-readobj")
        linked_anomalous_sections: list[str] = []
        if readobj_bin.is_file():
            sec_out, _, _ = run_cmd([readobj_bin, "--sections", str(exe_path)], env=env)
            for line in sec_out.splitlines():
                m_sec = re.match(r"^\s*Name:\s*([^\s(]+)", line)
                if m_sec:
                    sname = m_sec.group(1).strip()
                    if re.search(r"(?:\.lyra(?:\.|$)|__lyra_)", sname, re.IGNORECASE) and not re.search(
                        r"(?:\.text\.lyra\.preinit\b|__lyra_preinit\b)", sname, re.IGNORECASE
                    ):
                        linked_anomalous_sections.append(sname)
            linked_anomalous_sections = sorted(set(linked_anomalous_sections))

        ns_samples = []
        for _ in range(runs):
            out, _, _ = run_cmd([exe_path], env=env)
            m = re.search(
                r"oracle=([0-9a-f]{8})\s+tok0=([0-9a-f]{8})\s+"
                r"tok1=([0-9a-f]{8})\s+trig=([0-9]+)\s+"
                r"bench=([0-9a-f]{8})\s+ns=([0-9]+)",
                out,
            )
            if not m:
                raise RuntimeError(f"{prof}: unexpected binary output: {out!r}")
            got = {
                "oracle": m.group(1),
                "tok0": m.group(2),
                "tok1": m.group(3),
                "trig": m.group(4),
                "bench": m.group(5),
            }
            if got != expected:
                raise RuntimeError(
                    f"{prof}: behavioral mismatch! got={got} expected={expected}"
                )
            ns_samples.append(int(m.group(6)))

        profile_results[prof] = {
            "flags": flags,
            "seed": seed if flags is not None else None,
            "compile_seconds": round(compile_s, 4),
            "object_bytes": len(obj_bytes),
            "executable_bytes": exe_path.stat().st_size,
            "linked_anomalous_lyra_sections": linked_anomalous_sections,
            "sections": size_info,
            "runtime_ns_samples": ns_samples,
            "runtime_ns_median": int(statistics.median(ns_samples)),
            "static_recovery": static_recovery,
            "structural": structural,
            "artifacts": {
                "object": str(inspect_objs[0]),
                **({"objects": [str(p) for p in inspect_objs]} if len(inspect_objs) > 1 else {}),
                "executable": str(exe_path),
                "disassembly": str(disasm_path),
                "data_sections": str(data_dump_path),
                "symbol_table": str(sym_dump_path),
                "relocations": str(reloc_dump_path),
                **({"archive": str(archive_path)} if archive_path is not None else {}),
            },
        }

    # Attach deltas vs plain and no-passes when present.
    base_plain = profile_results.get("plain")
    base_nopass = profile_results.get("no-passes")
    for prof, entry in profile_results.items():
        if base_plain and base_plain["runtime_ns_median"] > 0:
            entry["runtime_ratio_vs_plain"] = round(
                entry["runtime_ns_median"] / base_plain["runtime_ns_median"], 3
            )
        if base_nopass and base_nopass["runtime_ns_median"] > 0:
            entry["runtime_ratio_vs_no_pass"] = round(
                entry["runtime_ns_median"] / base_nopass["runtime_ns_median"], 3
            )
        if base_nopass and base_nopass["sections"]["text"] and entry["sections"]["text"]:
            entry["text_ratio_vs_no_pass"] = round(
                entry["sections"]["text"] / base_nopass["sections"]["text"], 3
            )
        if base_nopass:
            changed = {}
            for sym, metrics in entry["structural"]["witness_symbols"].items():
                ref = base_nopass["structural"]["witness_symbols"].get(sym)
                changed[sym] = (ref is None) or (metrics["code_sha256"] != ref["code_sha256"])
            entry["witness_machine_code_changed_vs_no_pass"] = changed

    report = {
        "schema": 1,
        "suite": suite,
        "lto": lto,
        "whole_program_lto": whole_program_lto,
        "host": {
            "system": platform.system(),
            "machine": platform.machine(),
            "clang_version": clang_ver.splitlines()[0] if clang_ver else "",
        },
        "seed": seed,
        "runs": runs,
        "randomize_constants": randomize_constants,
        **({"v13_constants": v13_consts} if v13_consts is not None else {}),
        "oracle": expected,
        "mba_o3_probe": mba_probe,
        "profiles": profile_results,
        "limitations": LIMITATIONS,
    }
    if export_tasks:
        report["blinded_export"] = export_blinded_tasks(
            report, out_dir, seed, suite=suite,
            export_shared_lib=export_shared_lib,
            export_decompiled=export_decompiled,
            ghidra_headless=resolved_ghidra,
            clang_bin=clang_bin, clangxx_bin=clangxx_bin,
            rust_native_libs=rust_native_libs, env=env,
        )

    (out_dir / "report.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "summary.md").write_text(format_markdown_summary(report), encoding="utf-8")
    return report


def format_markdown_summary(report: dict) -> str:
    lines = [
        "# Held-out Analysis Impact & Cost Summary",
        "",
        f"- Host: `{report['host']['system']} {report['host']['machine']}`",
        f"- Clang: `{report['host']['clang_version']}`",
        f"- Suite: `{report.get('suite', 'default')}` | Mode: `{'whole-program-LTO' if report.get('whole_program_lto') else ('full-LTO' if report.get('lto') else 'native')}` | Seed: `{report['seed']}` | Runs/profile: `{report['runs']}`",
        "",
        "## Static Artifact Recovery, Structure & Runtime Cost",
        "",
        "| Profile | .text (B) | Insns | IndBr | Strings | SBOX | Magic | Med ns | vs no-pass |",
        "|---|---:|---:|---:|---:|---|---:|---:|---:|",
    ]
    for prof, entry in report["profiles"].items():
        text_sz = entry["sections"].get("text")
        insns = entry["structural"]["total_instructions"]
        indbr = entry["structural"]["total_indirect_branches"]
        rec = entry["static_recovery"]
        strs = f"{rec['canary_strings_exposed']}/{rec['canary_strings_total']}"
        sbox = "exposed" if rec["sbox_plaintext_exposed"] else "hidden"
        magic = f"{rec['magic_constants_exposed']}/{rec['magic_constants_total']}"
        med = entry["runtime_ns_median"]
        ratio = entry.get("runtime_ratio_vs_no_pass", "-")
        lines.append(
            f"| `{prof}` | {text_sz} | {insns} | {indbr} | {strs} | {sbox} | {magic} | {med} | {ratio}x |"
        )
    if any("decompiler_metrics" in e for e in report["profiles"].values()):
        lines.extend(["", "## Ghidra Headless Decompiler Metrics", ""])
        lines.append("| Profile | Funcs (ok/fail) | C Lines | Gotos | IndCalls | Warnings |")
        lines.append("|---|---:|---:|---:|---:|---:|")
        for prof, entry in report["profiles"].items():
            dm = entry.get("decompiler_metrics")
            if not dm:
                continue
            lines.append(
                f"| `{prof}` | {dm['decompiled_functions']}/{dm['decompile_failed_functions']} "
                f"| {dm['decompiled_lines']} | {dm['decompiled_gotos']} "
                f"| {dm['decompiled_indirect_calls']} | {dm['decompiled_warnings']} |"
            )
    lines.extend(["", "## `opt -O3` MBA Retention Probe", ""])
    lines.append("| Mode | probe_add32 (before -> after O3) | probe_add64 | probe_xor32 | Collapsed |")
    lines.append("|---|---:|---:|---:|---:|")
    for mode, info in report["mba_o3_probe"].items():
        b = info["before_o3_instructions"]
        a = info["after_o3_instructions"]
        lines.append(
            f"| `{mode}` | {b.get('probe_add32')} -> {a.get('probe_add32')} "
            f"| {b.get('probe_add64')} -> {a.get('probe_add64')} "
            f"| {b.get('probe_xor32')} -> {a.get('probe_xor32')} "
            f"| {info['collapsed_to_trivial_count']}/{len(a)} |"
        )
    lines.extend(["", "## Evidence Limits", ""])
    for note in report["limitations"]:
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lyra", type=Path, help="Path to lyra executable")
    parser.add_argument("--llvm-bin", help="Path to prepared LLVM 23 SDK bin directory")
    parser.add_argument("--output", type=Path, help="New output directory")
    parser.add_argument("--profiles", nargs="+", choices=list(PROFILES.keys()),
                        default=list(PROFILES.keys()),
                        help="Profiles to evaluate")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--suite", choices=list(SUITES), default="default",
                        help="Held-out fixture suite: 'default' (5-question baseline), 'coupled' (4-round non-triangular Feistel), 'protocol' (Suite v2 C fixture), 'rust' (Cargo staticlib Rust witness linked to native executable), 'cpp17' (idiomatic C++17 vtable/RAII/EH/STL fixture), 'multitu' (2-TU C witness testing cross-TU boundaries and full-LTO IPO), 'nonoracle' (non-invertible 6-round sponge table/handshake C witness), or 'macro_rust' (Suite v7 non-oracle lyra-macros annotated Rust witness exercising impl-block VM, FP/i128, VM-to-local boundary, and slice --string-stack)")
    parser.add_argument("--randomize-constants", action="store_true",
                        help="Derive seed-scoped randomized trigger constants (memorization control on v13_telemetry_router)")
    parser.add_argument("--lto", "--full-lto", dest="lto", action="store_true",
                        help="Compile C/C++ witness with -flto=full and link via --full-lto-link prepared LLD, evaluating post-LTO native objects and linked binary metadata")
    parser.add_argument("--whole-program-lto", action="store_true",
                        help="Compile C/C++ TUs to plain LLVM bitcode and run post-opt merged-bitcode obfuscation via `lyra cc --whole-program-lto`")
    parser.add_argument("--export-tasks", action="store_true",
                        help="Export label-blinded analysis task packets and private answer key")
    parser.add_argument("--export-shared-lib", action="store_true",
                        help="With --export-tasks, also export a standalone blinded witness shared library (without driver/oracle) for dynamic/debugger evaluation")
    parser.add_argument("--export-decompiled", action="store_true",
                        help="With --export-tasks --export-shared-lib, run headless Ghidra DecompInterface on each blinded shared library and include variant-XX.decompiled.c")
    parser.add_argument("--ghidra-headless", type=str,
                        help="Explicit path to Ghidra analyzeHeadless (defaults to GHIDRA_HEADLESS, PATH, or Homebrew Cellar)")
    parser.add_argument("--grade-responses", type=Path, nargs="+",
                        help="Grade one recorded analyst/LLM responses JSON file (or multiple files for SRE-Bench pass@k and majority-vote consistency aggregation)")
    parser.add_argument("--answer-key", type=Path,
                        help="Private answer key JSON produced by --export-tasks")
    args = parser.parse_args()

    if args.grade_responses:
        if not args.answer_key:
            parser.error("--grade-responses requires --answer-key")
        if len(args.grade_responses) == 1:
            graded = grade_responses(args.grade_responses[0], args.answer_key)
        else:
            graded = grade_multi_run_responses(args.grade_responses, args.answer_key)
        print(json.dumps(graded, indent=2))
        return 0

    if not args.lyra or not args.output:
        parser.error("--lyra and --output are required unless using --grade-responses")
    llvm_bin = resolve_llvm_bin(args.llvm_bin)
    ghidra_bin = resolve_ghidra_headless(args.ghidra_headless) if args.export_decompiled else None
    report = evaluate_profiles(
        args.lyra.resolve(), llvm_bin, args.output.resolve(),
        args.profiles, args.seed, args.runs, args.export_tasks,
        suite=args.suite, lto=args.lto, whole_program_lto=args.whole_program_lto,
        export_shared_lib=args.export_shared_lib,
        export_decompiled=args.export_decompiled,
        ghidra_headless=ghidra_bin,
        randomize_constants=args.randomize_constants,
    )
    print(format_markdown_summary(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
