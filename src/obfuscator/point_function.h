// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Shared 512-bit RSA trapdoor point-function equality emitter (`x == C`).
//
// At compile time, deterministically generates two independent 256-bit primes
// p and q (|p - q| >= 2^224, gcd(65537, (p - 1)(q - 1)) == 1, N = p * q >= 2^511),
// immediately discards p and q, and computes:
//   Target = Mont(Pad(C ^ P0)^65537 mod N)
// where Pad: {0,1}^64 -> [2^510, 2^511) is strictly injective (Pad[0] = L0)
// and therefore Pad(x) < N unconditionally. By CRT on Z_p x Z_q, y -> y^65537
// mod N is an exact bijection on ALL of Z_N (including multiples of p or q),
// guaranteeing zero false positives and zero false negatives for every x.

#ifndef LYRA_POINT_FUNCTION_H
#define LYRA_POINT_FUNCTION_H

#include "llvm/ADT/Twine.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Metadata.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Support/ModRef.h"
#include "llvm/Support/raw_ostream.h"

#include <array>
#include <cstdint>
#include <string>

namespace lyra {

constexpr unsigned kPfLimbs = 8;
constexpr unsigned kPfTableWords = 33; // N[8], Ninv[1], R2[8], PadK[8], Target[8]
constexpr unsigned kPfMinMemEqBytes = 4;
constexpr unsigned kPfMaxMemEqBytes = 56;
constexpr const char *kPfHelperName = "__lyra_pf_check";
constexpr const char *kPfMemEqHelperName = "__lyra_pf_memeq";

// Portable FIPS 180-4 SHA-256 for cryptographically one-way, domain-separated
// RSA prime and pad-parameter derivation (no invertible PRNG state shared
// between emitted .rodata parameters and discarded compile-time primes p, q).
inline std::array<uint8_t, 32> pfSha256(const uint8_t *Data, size_t Len) {
  static constexpr uint32_t K[64] = {
      0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
      0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
      0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
      0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
      0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
      0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
      0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
      0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
      0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
      0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
      0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
      0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
      0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
      0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
      0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
      0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
  };
  uint32_t H[8] = {
      0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
  };
  auto Rotr = [](uint32_t X, unsigned N) -> uint32_t {
    return (X >> N) | (X << (32u - N));
  };
  auto Compress = [&](const uint8_t Block[64]) {
    uint32_t W[64];
    for (unsigned I = 0; I != 16; ++I) {
      W[I] = (static_cast<uint32_t>(Block[4 * I]) << 24) |
             (static_cast<uint32_t>(Block[4 * I + 1]) << 16) |
             (static_cast<uint32_t>(Block[4 * I + 2]) << 8) |
             static_cast<uint32_t>(Block[4 * I + 3]);
    }
    for (unsigned I = 16; I != 64; ++I) {
      uint32_t S0 = Rotr(W[I - 15], 7) ^ Rotr(W[I - 15], 18) ^ (W[I - 15] >> 3);
      uint32_t S1 = Rotr(W[I - 2], 17) ^ Rotr(W[I - 2], 19) ^ (W[I - 2] >> 10);
      W[I] = W[I - 16] + S0 + W[I - 7] + S1;
    }
    uint32_t A = H[0], B = H[1], C = H[2], D = H[3];
    uint32_t E = H[4], F = H[5], G = H[6], HH = H[7];
    for (unsigned I = 0; I != 64; ++I) {
      uint32_t S1 = Rotr(E, 6) ^ Rotr(E, 11) ^ Rotr(E, 25);
      uint32_t Ch = (E & F) ^ ((~E) & G);
      uint32_t T1 = HH + S1 + Ch + K[I] + W[I];
      uint32_t S0 = Rotr(A, 2) ^ Rotr(A, 13) ^ Rotr(A, 22);
      uint32_t Maj = (A & B) ^ (A & C) ^ (B & C);
      uint32_t T2 = S0 + Maj;
      HH = G;
      G = F;
      F = E;
      E = D + T1;
      D = C;
      C = B;
      B = A;
      A = T1 + T2;
    }
    H[0] += A;
    H[1] += B;
    H[2] += C;
    H[3] += D;
    H[4] += E;
    H[5] += F;
    H[6] += G;
    H[7] += HH;
  };
  size_t Off = 0;
  while (Off + 64 <= Len) {
    Compress(Data + Off);
    Off += 64;
  }
  uint8_t Tail[128] = {};
  size_t Rem = Len - Off;
  for (size_t I = 0; I != Rem; ++I)
    Tail[I] = Data[Off + I];
  Tail[Rem] = 0x80u;
  size_t TotalBytes = (Rem + 9 <= 64) ? 64 : 128;
  uint64_t BitLen = static_cast<uint64_t>(Len) * 8;
  for (unsigned I = 0; I != 8; ++I)
    Tail[TotalBytes - 1 - I] = static_cast<uint8_t>(BitLen >> (8 * I));
  Compress(Tail);
  if (TotalBytes == 128)
    Compress(Tail + 64);
  std::array<uint8_t, 32> Out{};
  for (unsigned I = 0; I != 8; ++I) {
    Out[4 * I] = static_cast<uint8_t>(H[I] >> 24);
    Out[4 * I + 1] = static_cast<uint8_t>(H[I] >> 16);
    Out[4 * I + 2] = static_cast<uint8_t>(H[I] >> 8);
    Out[4 * I + 3] = static_cast<uint8_t>(H[I]);
  }
  return Out;
}

struct PfCsprng {
  std::array<uint8_t, 32> Key{};
  uint64_t Counter = 0;
  std::array<uint64_t, 4> Buf{};
  unsigned Pos = 4;

  static PfCsprng derive(const char *Domain, uint64_t Seed, uint64_t Extra1,
                         uint64_t Extra2) {
    uint8_t Msg[40] = {};
    for (unsigned I = 0; I != 16 && Domain[I] != '\0'; ++I)
      Msg[I] = static_cast<uint8_t>(Domain[I]);
    auto Put64 = [&](unsigned Off, uint64_t V) {
      for (unsigned B = 0; B != 8; ++B)
        Msg[Off + B] = static_cast<uint8_t>(V >> (8 * B));
    };
    Put64(16, Seed);
    Put64(24, Extra1);
    Put64(32, Extra2);
    PfCsprng R;
    R.Key = pfSha256(Msg, sizeof(Msg));
    return R;
  }

  uint64_t nextU64() {
    if (Pos == 4) {
      uint8_t Block[40];
      for (unsigned I = 0; I != 32; ++I)
        Block[I] = Key[I];
      for (unsigned B = 0; B != 8; ++B)
        Block[32 + B] = static_cast<uint8_t>(Counter >> (8 * B));
      ++Counter;
      auto Digest = pfSha256(Block, sizeof(Block));
      for (unsigned W = 0; W != 4; ++W) {
        uint64_t V = 0;
        for (unsigned B = 0; B != 8; ++B)
          V |= static_cast<uint64_t>(Digest[8 * W + B]) << (8 * B);
        Buf[W] = V;
      }
      Pos = 0;
    }
    return Buf[Pos++];
  }
};

inline bool pfEligibleConstant(unsigned Width, uint64_t Value) {
  if (Width != 32 && Width != 64)
    return false;
  uint64_t Mask = Width == 64 ? ~UINT64_C(0) : UINT64_C(0xffffffff);
  uint64_t V = Value & Mask;
  uint64_t NegV = (UINT64_C(0) - V) & Mask;
  return V > UINT64_C(255) && NegV > UINT64_C(255);
}

inline void pfMul64(uint64_t A, uint64_t B, uint64_t &Hi, uint64_t &Lo) {
  uint64_t A0 = A & UINT64_C(0xffffffff);
  uint64_t A1 = A >> 32;
  uint64_t B0 = B & UINT64_C(0xffffffff);
  uint64_t B1 = B >> 32;
  uint64_t P00 = A0 * B0;
  uint64_t P01 = A0 * B1;
  uint64_t P10 = A1 * B0;
  uint64_t P11 = A1 * B1;
  uint64_t Mid = (P00 >> 32) + (P01 & UINT64_C(0xffffffff)) +
                 (P10 & UINT64_C(0xffffffff));
  Lo = (P00 & UINT64_C(0xffffffff)) | (Mid << 32);
  Hi = P11 + (P01 >> 32) + (P10 >> 32) + (Mid >> 32);
}

inline void pfMac64(uint64_t Acc, uint64_t A, uint64_t B, uint64_t CarryIn,
                    uint64_t &Hi, uint64_t &Lo) {
  uint64_t PHi = 0;
  uint64_t PLo = 0;
  pfMul64(A, B, PHi, PLo);
  uint64_t S1 = PLo + Acc;
  uint64_t C1 = S1 < PLo ? UINT64_C(1) : UINT64_C(0);
  uint64_t S2 = S1 + CarryIn;
  uint64_t C2 = S2 < S1 ? UINT64_C(1) : UINT64_C(0);
  Lo = S2;
  Hi = PHi + C1 + C2;
}

inline uint64_t pfMontInv(uint64_t N0) {
  uint64_t Inv = 1;
  for (unsigned I = 0; I != 6; ++I)
    Inv *= UINT64_C(2) - N0 * Inv;
  return UINT64_C(0) - Inv;
}

template <unsigned K>
inline bool pfGeq(const std::array<uint64_t, K> &A,
                  const std::array<uint64_t, K> &B) {
  for (unsigned I = K; I != 0; --I) {
    if (A[I - 1] != B[I - 1])
      return A[I - 1] > B[I - 1];
  }
  return true;
}

template <unsigned K>
inline uint64_t pfSub(std::array<uint64_t, K> &Dst,
                      const std::array<uint64_t, K> &A,
                      const std::array<uint64_t, K> &B) {
  uint64_t Borrow = 0;
  for (unsigned I = 0; I != K; ++I) {
    uint64_t T1 = A[I] - B[I];
    uint64_t B1 = A[I] < B[I] ? UINT64_C(1) : UINT64_C(0);
    uint64_t T2 = T1 - Borrow;
    uint64_t B2 = T1 < Borrow ? UINT64_C(1) : UINT64_C(0);
    Dst[I] = T2;
    Borrow = B1 + B2;
  }
  return Borrow;
}

template <unsigned K>
inline std::array<uint64_t, K> pfComputeR2(const std::array<uint64_t, K> &N) {
  std::array<uint64_t, K> R{};
  R[0] = 1;
  for (unsigned Bit = 0; Bit != 2 * 64 * K; ++Bit) {
    uint64_t Carry = 0;
    for (unsigned J = 0; J != K; ++J) {
      uint64_t NextCarry = R[J] >> 63;
      R[J] = (R[J] << 1) | Carry;
      Carry = NextCarry;
    }
    if (Carry || pfGeq<K>(R, N))
      pfSub<K>(R, R, N);
  }
  return R;
}

template <unsigned K>
inline std::array<uint64_t, K> pfMontMul(const std::array<uint64_t, K> &A,
                                         const std::array<uint64_t, K> &B,
                                         const std::array<uint64_t, K> &N,
                                         uint64_t Ninv) {
  std::array<uint64_t, K + 1> T{};
  for (unsigned I = 0; I != K; ++I) {
    uint64_t Carry = 0;
    for (unsigned J = 0; J != K; ++J) {
      uint64_t Hi = 0;
      uint64_t Lo = 0;
      pfMac64(T[J], A[I], B[J], Carry, Hi, Lo);
      T[J] = Lo;
      Carry = Hi;
    }
    uint64_t S = T[K] + Carry;
    uint64_t Extra = S < T[K] ? UINT64_C(1) : UINT64_C(0);
    T[K] = S;

    uint64_t M = T[0] * Ninv;
    uint64_t RHi = 0;
    uint64_t RLo = 0;
    pfMac64(T[0], M, N[0], 0, RHi, RLo);
    uint64_t RCarry = RHi;
    for (unsigned J = 1; J != K; ++J) {
      pfMac64(T[J], M, N[J], RCarry, RHi, RLo);
      T[J - 1] = RLo;
      RCarry = RHi;
    }
    uint64_t RS = T[K] + RCarry;
    uint64_t RExtra = RS < T[K] ? UINT64_C(1) : UINT64_C(0);
    T[K - 1] = RS;
    T[K] = Extra + RExtra;
  }
  std::array<uint64_t, K> Trunc{};
  for (unsigned J = 0; J != K; ++J)
    Trunc[J] = T[J];
  std::array<uint64_t, K> Diff{};
  uint64_t Borrow = pfSub<K>(Diff, Trunc, N);
  return T[K] >= Borrow ? Diff : Trunc;
}

template <unsigned K>
inline uint32_t pfModSmall(const std::array<uint64_t, K> &A, uint32_t Mod) {
  uint64_t Rem = 0;
  for (unsigned I = K; I != 0; --I) {
    uint64_t W = A[I - 1];
    Rem = ((Rem << 32) | (W >> 32)) % Mod;
    Rem = ((Rem << 32) | (W & UINT64_C(0xffffffff))) % Mod;
  }
  return static_cast<uint32_t>(Rem);
}

inline bool pfIsProbablePrime256(const std::array<uint64_t, 4> &P,
                                 PfCsprng &Rng) {
  if ((P[0] & UINT64_C(1)) == 0 || P[3] < (UINT64_C(3) << 62))
    return false;
  static constexpr uint16_t kSmallPrimes[] = {
      3,   5,   7,   11,  13,  17,  19,  23,  29,  31,  37,  41,  43,  47,
      53,  59,  61,  67,  71,  73,  79,  83,  89,  97,  101, 103, 107, 109,
      113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191,
      193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269,
      271, 277, 281, 283, 293, 307, 311, 313, 317, 331, 337, 347, 349, 353,
      359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421, 431, 433, 439,
      443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523,
      541, 547, 557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613, 617,
      619, 631, 641, 643, 647, 653, 659, 661, 673, 677, 683, 691, 701, 709,
      719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797, 809, 811,
      821, 823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907,
      911, 919, 929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997,
  };
  for (uint16_t R : kSmallPrimes) {
    if (pfModSmall<4>(P, R) == 0)
      return false;
  }
  // Ensure gcd(65537, P - 1) == 1 (65537 is prime, so P mod 65537 != 1).
  if (pfModSmall<4>(P, 65537u) == 1u)
    return false;

  std::array<uint64_t, 4> PMinus1 = P;
  PMinus1[0] -= 1;
  unsigned S = 0;
  while (S < 256 && ((PMinus1[S / 64] >> (S % 64)) & UINT64_C(1)) == 0)
    ++S;
  std::array<uint64_t, 4> D{};
  unsigned WordShift = S / 64;
  unsigned BitShift = S % 64;
  for (unsigned I = 0; I != 4; ++I) {
    if (I + WordShift < 4) {
      uint64_t Lo = PMinus1[I + WordShift] >> BitShift;
      uint64_t Hi = (BitShift != 0 && I + WordShift + 1 < 4)
                        ? (PMinus1[I + WordShift + 1] << (64 - BitShift))
                        : UINT64_C(0);
      D[I] = Lo | Hi;
    }
  }
  int HighBit = 255;
  while (HighBit > 0 &&
         ((D[HighBit / 64] >> (HighBit % 64)) & UINT64_C(1)) == 0)
    --HighBit;

  uint64_t Ninv = pfMontInv(P[0]);
  auto R2 = pfComputeR2<4>(P);
  std::array<uint64_t, 4> One{1, 0, 0, 0};
  auto OneM = pfMontMul<4>(One, R2, P, Ninv);
  auto NegOneM = pfMontMul<4>(PMinus1, R2, P, Ninv);

  static constexpr uint64_t kFixedBases[12] = {2,  3,  5,  7,  11, 13,
                                               17, 19, 23, 29, 31, 37};
  for (unsigned Round = 0; Round != 32; ++Round) {
    uint64_t Base = Round < 12 ? kFixedBases[Round]
                               : (Rng.nextU64() | UINT64_C(2));
    std::array<uint64_t, 4> BaseArr{Base, 0, 0, 0};
    auto BaseM = pfMontMul<4>(BaseArr, R2, P, Ninv);
    auto X = OneM;
    for (int Bit = HighBit; Bit >= 0; --Bit) {
      X = pfMontMul<4>(X, X, P, Ninv);
      if ((D[Bit / 64] >> (Bit % 64)) & UINT64_C(1))
        X = pfMontMul<4>(X, BaseM, P, Ninv);
    }
    if (X == OneM || X == NegOneM)
      continue;
    bool Passed = false;
    for (unsigned R = 1; R < S; ++R) {
      X = pfMontMul<4>(X, X, P, Ninv);
      if (X == NegOneM) {
        Passed = true;
        break;
      }
    }
    if (!Passed)
      return false;
  }
  return true;
}

inline std::array<uint64_t, 4> pfGeneratePrime256(PfCsprng &Rng) {
  auto Draw = [&]() {
    std::array<uint64_t, 4> P{};
    for (unsigned I = 0; I != 4; ++I)
      P[I] = Rng.nextU64();
    P[3] |= (UINT64_C(3) << 62);
    P[0] |= UINT64_C(1);
    return P;
  };
  auto P = Draw();
  while (!pfIsProbablePrime256(P, Rng)) {
    uint64_t Carry = 2;
    for (unsigned I = 0; I != 4 && Carry != 0; ++I) {
      uint64_t Sum = P[I] + Carry;
      Carry = Sum < P[I] ? UINT64_C(1) : UINT64_C(0);
      P[I] = Sum;
    }
    if (Carry != 0 || P[3] < (UINT64_C(3) << 62))
      P = Draw();
  }
  return P;
}

inline std::array<uint64_t, 8> pfMul4x4To8(const std::array<uint64_t, 4> &A,
                                           const std::array<uint64_t, 4> &B) {
  std::array<uint64_t, 8> Out{};
  for (unsigned I = 0; I != 4; ++I) {
    uint64_t Carry = 0;
    for (unsigned J = 0; J != 4; ++J) {
      uint64_t Hi = 0;
      uint64_t Lo = 0;
      pfMac64(Out[I + J], A[I], B[J], Carry, Hi, Lo);
      Out[I + J] = Lo;
      Carry = Hi;
    }
    Out[I + 4] += Carry;
  }
  return Out;
}

inline std::array<uint64_t, kPfLimbs>
pfPad(uint64_t L0, const std::array<uint64_t, kPfLimbs> &PadK) {
  std::array<uint64_t, kPfLimbs> Pad{};
  Pad[0] = L0;
  for (unsigned I = 1; I != kPfLimbs; ++I) {
    uint64_t Prev = Pad[I - 1];
    uint64_t M = Prev ^ (Prev >> 30);
    uint64_t T = M * PadK[I] + PadK[I - 1];
    Pad[I] = T ^ (T >> 27);
  }
  Pad[kPfLimbs - 1] =
      (Pad[kPfLimbs - 1] & UINT64_C(0x3fffffffffffffff)) |
      UINT64_C(0x4000000000000000);
  return Pad;
}

inline std::array<uint64_t, kPfLimbs>
pfMontExp65537(const std::array<uint64_t, kPfLimbs> &Pad,
               const std::array<uint64_t, kPfLimbs> &N, uint64_t Ninv,
               const std::array<uint64_t, kPfLimbs> &R2) {
  auto Base = pfMontMul<kPfLimbs>(Pad, R2, N, Ninv);
  auto Acc = Base;
  for (unsigned Step = 0; Step != 16; ++Step)
    Acc = pfMontMul<kPfLimbs>(Acc, Acc, N, Ninv);
  return pfMontMul<kPfLimbs>(Acc, Base, N, Ninv);
}

inline void pfBuildParams(uint64_t TargetConst, uint64_t &Seed, uint64_t &OutP0,
                          std::array<uint64_t, kPfTableWords> &OutTable) {
  // Derive cryptographically independent 256-bit SHA-256 CSPRNG streams:
  // - PrimeRng binds TargetConst so even knowing caller Seed cannot reproduce
  //   p, q without already knowing TargetConst.
  // - PadRng is domain-separated from PrimeRng, so emitted .rodata PadK / P0
  //   constants leak zero state about p, q or caller Seed.
  // - Caller Seed is advanced one-way via SHA-256 to sever downstream state.
  PfCsprng PrimeRng =
      PfCsprng::derive("lyra.pf.prime.v1", Seed, TargetConst, 0);
  PfCsprng PadRng = PfCsprng::derive("lyra.pf.pad.v1", Seed, 0, 0);
  PfCsprng AdvRng = PfCsprng::derive("lyra.pf.adv.v1", Seed, 0, 0);
  Seed = AdvRng.nextU64();

  auto P = pfGeneratePrime256(PrimeRng);
  auto Q = pfGeneratePrime256(PrimeRng);
  while (Q == P ||
         (P[3] > Q[3] ? (P[3] - Q[3]) : (Q[3] - P[3])) < (UINT64_C(1) << 32)) {
    Q = pfGeneratePrime256(PrimeRng);
  }
  auto N = pfMul4x4To8(P, Q);
  uint64_t Ninv = pfMontInv(N[0]);
  auto R2 = pfComputeR2<kPfLimbs>(N);
  OutP0 = PadRng.nextU64() | UINT64_C(1);
  std::array<uint64_t, kPfLimbs> PadK{};
  for (unsigned I = 0; I != kPfLimbs; ++I)
    PadK[I] = PadRng.nextU64() | (I == 0 ? UINT64_C(0) : UINT64_C(1));
  auto Pad = pfPad(TargetConst ^ OutP0, PadK);
  auto Target = pfMontExp65537(Pad, N, Ninv, R2);
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[I] = N[I];
  OutTable[8] = Ninv;
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[9 + I] = R2[I];
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[17 + I] = PadK[I];
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[25 + I] = Target[I];
}

// Builds RSA-512 point-function parameters for an exact byte-slice equality
// check on `Bytes[0..Len)` (`4 <= Len <= 56`, i.e., up to 448 bits packed
// directly into limbs 0..6, leaving limb 7 fixed in [2^62, 2^63) so Pad < N
// is strictly injective with mathematically zero false positives).
inline void pfBuildMemEqParams(const uint8_t *Bytes, size_t Len, uint64_t &Seed,
                               std::array<uint64_t, kPfTableWords> &OutTable) {
  uint8_t DigMsg[16 + 8 + kPfMaxMemEqBytes] = {};
  static constexpr const char kDigDom[16] = "lyra.pf.mdig.v1";
  for (unsigned I = 0; I != 15; ++I)
    DigMsg[I] = static_cast<uint8_t>(kDigDom[I]);
  uint64_t Len64 = static_cast<uint64_t>(Len);
  for (unsigned B = 0; B != 8; ++B)
    DigMsg[16 + B] = static_cast<uint8_t>(Len64 >> (8 * B));
  for (size_t K = 0; K != Len && K != kPfMaxMemEqBytes; ++K)
    DigMsg[24 + K] = Bytes[K];
  auto Digest = pfSha256(DigMsg, 24 + (Len <= kPfMaxMemEqBytes ? Len : kPfMaxMemEqBytes));
  uint64_t D0 = 0;
  uint64_t D1 = 0;
  for (unsigned B = 0; B != 8; ++B) {
    D0 |= static_cast<uint64_t>(Digest[B]) << (8 * B);
    D1 |= static_cast<uint64_t>(Digest[8 + B]) << (8 * B);
  }

  PfCsprng PrimeRng = PfCsprng::derive("lyra.pf.mprm.v1", Seed, D0, D1);
  PfCsprng PadRng = PfCsprng::derive("lyra.pf.mpad.v1", Seed, 0, 0);
  PfCsprng AdvRng = PfCsprng::derive("lyra.pf.madv.v1", Seed, 0, 0);
  Seed = AdvRng.nextU64();

  auto P = pfGeneratePrime256(PrimeRng);
  auto Q = pfGeneratePrime256(PrimeRng);
  while (Q == P ||
         (P[3] > Q[3] ? (P[3] - Q[3]) : (Q[3] - P[3])) < (UINT64_C(1) << 32)) {
    Q = pfGeneratePrime256(PrimeRng);
  }
  auto N = pfMul4x4To8(P, Q);
  uint64_t Ninv = pfMontInv(N[0]);
  auto R2 = pfComputeR2<kPfLimbs>(N);
  std::array<uint64_t, kPfLimbs> PadK{};
  for (unsigned I = 0; I != kPfLimbs; ++I)
    PadK[I] = PadRng.nextU64();
  PadK[kPfLimbs - 1] = (PadK[kPfLimbs - 1] & UINT64_C(0x3fffffffffffffff)) |
                       UINT64_C(0x4000000000000000);
  std::array<uint64_t, kPfLimbs> Pad = PadK;
  for (size_t K = 0; K != Len && K != kPfMaxMemEqBytes; ++K)
    Pad[K >> 3] ^= static_cast<uint64_t>(Bytes[K]) << ((K & 7u) * 8u);
  auto Target = pfMontExp65537(Pad, N, Ninv, R2);
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[I] = N[I];
  OutTable[8] = Ninv;
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[9 + I] = R2[I];
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[17 + I] = PadK[I];
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[25 + I] = Target[I];
}

inline llvm::GlobalVariable *
pfCreateParamGlobal(llvm::Module &M, const llvm::Twine &Name,
                    const std::array<uint64_t, kPfTableWords> &Table) {
  llvm::LLVMContext &C = M.getContext();
  llvm::IntegerType *I64 = llvm::Type::getInt64Ty(C);
  llvm::ArrayType *ArrTy = llvm::ArrayType::get(I64, kPfTableWords);
  llvm::SmallVector<llvm::Constant *, kPfTableWords> Elems;
  Elems.reserve(kPfTableWords);
  for (uint64_t W : Table)
    Elems.push_back(llvm::ConstantInt::get(I64, W));
  auto *GV = new llvm::GlobalVariable(
      M, ArrTy, /*isConstant=*/true, llvm::GlobalValue::PrivateLinkage,
      llvm::ConstantArray::get(ArrTy, Elems), Name);
  GV->setUnnamedAddr(llvm::GlobalValue::UnnamedAddr::Global);
  GV->setAlignment(llvm::Align(8));
  GV->setMetadata("lyra.runtime", llvm::MDNode::get(C, {}));
  return GV;
}

inline void emitPfMontVerifyBody(llvm::IRBuilder<> &B, llvm::LLVMContext &C,
                                 llvm::Function *Fn, llvm::AllocaInst *Pad,
                                 llvm::AllocaInst *Base, llvm::AllocaInst *Acc,
                                 llvm::AllocaInst *Tmp, llvm::AllocaInst *Diff,
                                 llvm::BasicBlock *PadDoneBB,
                                 llvm::Value *NPtr, llvm::Value *Ninv,
                                 llvm::Value *R2Ptr, llvm::Value *TgtPtr) {
  llvm::IntegerType *I32 = llvm::Type::getInt32Ty(C);
  llvm::IntegerType *I64 = llvm::Type::getInt64Ty(C);
  llvm::IntegerType *I128 = llvm::Type::getInt128Ty(C);

  auto *ExpHeadBB = llvm::BasicBlock::Create(C, "pf.exp.head", Fn);
  auto *ZeroLoopBB = llvm::BasicBlock::Create(C, "pf.zero.loop", Fn);
  auto *CiosHeadBB = llvm::BasicBlock::Create(C, "pf.cios.i", Fn);
  auto *MulLoopBB = llvm::BasicBlock::Create(C, "pf.mul.j", Fn);
  auto *RedPrepBB = llvm::BasicBlock::Create(C, "pf.red.prep", Fn);
  auto *RedLoopBB = llvm::BasicBlock::Create(C, "pf.red.j", Fn);
  auto *CiosLatchBB = llvm::BasicBlock::Create(C, "pf.cios.latch", Fn);
  auto *SubPrepBB = llvm::BasicBlock::Create(C, "pf.sub.prep", Fn);
  auto *SubLoopBB = llvm::BasicBlock::Create(C, "pf.sub.j", Fn);
  auto *WbPrepBB = llvm::BasicBlock::Create(C, "pf.wb.prep", Fn);
  auto *WbLoopBB = llvm::BasicBlock::Create(C, "pf.wb.j", Fn);
  auto *BaseCheckBB = llvm::BasicBlock::Create(C, "pf.base.chk", Fn);
  auto *BaseCopyBB = llvm::BasicBlock::Create(C, "pf.base.cp", Fn);
  auto *ExpLatchBB = llvm::BasicBlock::Create(C, "pf.exp.latch", Fn);
  auto *CmpPrepBB = llvm::BasicBlock::Create(C, "pf.cmp.prep", Fn);
  auto *CmpLoopBB = llvm::BasicBlock::Create(C, "pf.cmp.j", Fn);
  auto *RetBB = llvm::BasicBlock::Create(C, "pf.ret", Fn);

  auto Idx64Ptr = [&](llvm::Value *BasePtr, llvm::Value *Idx,
                      const char *Name) {
    return B.CreateInBoundsGEP(I64, BasePtr, Idx, Name);
  };

  B.CreateBr(ExpHeadBB);

  // Outer exponentiation loop:
  //   step = 0:      Acc = MontMul(Pad, R2); Base = Acc
  //   step = 1..16:  Acc = MontMul(Acc, Acc)
  //   step = 17:     Acc = MontMul(Acc, Base)
  B.SetInsertPoint(ExpHeadBB);
  llvm::PHINode *Step = B.CreatePHI(I32, 2, "pf.step");
  Step->addIncoming(B.getInt32(0), PadDoneBB);
  llvm::Value *IsStep0 = B.CreateICmpEQ(Step, B.getInt32(0), "pf.s0");
  llvm::Value *IsStep17 = B.CreateICmpEQ(Step, B.getInt32(17), "pf.s17");
  llvm::Value *APtr = B.CreateSelect(IsStep0, Pad, Acc, "pf.aptr");
  llvm::Value *BNon0 = B.CreateSelect(IsStep17, Base, Acc, "pf.bptr1");
  llvm::Value *BPtr = B.CreateSelect(IsStep0, R2Ptr, BNon0, "pf.bptr");
  B.CreateBr(ZeroLoopBB);

  // Zero Tmp[0..8].
  B.SetInsertPoint(ZeroLoopBB);
  llvm::PHINode *ZeroI = B.CreatePHI(I32, 2, "pf.zi");
  ZeroI->addIncoming(B.getInt32(0), ExpHeadBB);
  B.CreateStore(llvm::ConstantInt::get(I64, 0),
                Idx64Ptr(Tmp, ZeroI, "pf.zt"));
  llvm::Value *ZeroNext = B.CreateAdd(ZeroI, B.getInt32(1), "pf.zi.n");
  ZeroI->addIncoming(ZeroNext, ZeroLoopBB);
  B.CreateCondBr(B.CreateICmpEQ(ZeroNext, B.getInt32(kPfLimbs + 1), "pf.zdone"),
                 CiosHeadBB, ZeroLoopBB);

  // CIOS outer loop: i = 0..7.
  B.SetInsertPoint(CiosHeadBB);
  llvm::PHINode *CiosI = B.CreatePHI(I32, 2, "pf.ci");
  CiosI->addIncoming(B.getInt32(0), ZeroLoopBB);
  llvm::Value *Ai64 =
      B.CreateLoad(I64, Idx64Ptr(APtr, CiosI, "pf.ai.p"), "pf.ai");
  llvm::Value *Ai128 = B.CreateZExt(Ai64, I128, "pf.ai128");
  B.CreateBr(MulLoopBB);

  // Inner multiply-add loop: j = 0..7.
  B.SetInsertPoint(MulLoopBB);
  llvm::PHINode *MulJ = B.CreatePHI(I32, 2, "pf.mj");
  llvm::PHINode *MulC = B.CreatePHI(I64, 2, "pf.mc");
  MulJ->addIncoming(B.getInt32(0), CiosHeadBB);
  MulC->addIncoming(llvm::ConstantInt::get(I64, 0), CiosHeadBB);
  llvm::Value *TjP = Idx64Ptr(Tmp, MulJ, "pf.tj.p");
  llvm::Value *Tj = B.CreateLoad(I64, TjP, "pf.tj");
  llvm::Value *Bj =
      B.CreateLoad(I64, Idx64Ptr(BPtr, MulJ, "pf.bj.p"), "pf.bj");
  llvm::Value *Prod =
      B.CreateMul(Ai128, B.CreateZExt(Bj, I128, "pf.bj128"), "pf.prod");
  llvm::Value *MSum1 =
      B.CreateAdd(Prod, B.CreateZExt(Tj, I128, "pf.tj128"), "pf.ms1");
  llvm::Value *MSum =
      B.CreateAdd(MSum1, B.CreateZExt(MulC, I128, "pf.mc128"), "pf.ms");
  B.CreateStore(B.CreateTrunc(MSum, I64, "pf.mlo"), TjP);
  llvm::Value *MulCNext = B.CreateTrunc(
      B.CreateLShr(MSum, llvm::ConstantInt::get(I128, 64), "pf.mhi128"), I64,
      "pf.mhi");
  llvm::Value *MulJNext = B.CreateAdd(MulJ, B.getInt32(1), "pf.mj.n");
  MulJ->addIncoming(MulJNext, MulLoopBB);
  MulC->addIncoming(MulCNext, MulLoopBB);
  B.CreateCondBr(B.CreateICmpEQ(MulJNext, B.getInt32(kPfLimbs), "pf.mdone"),
                 RedPrepBB, MulLoopBB);

  // Add carry into Tmp[8] and prepare Montgomery reduction step.
  B.SetInsertPoint(RedPrepBB);
  llvm::Value *T8P = Idx64Ptr(Tmp, B.getInt32(kPfLimbs), "pf.t8.p");
  llvm::Value *T8Old = B.CreateLoad(I64, T8P, "pf.t8.o");
  llvm::Value *T8Sum = B.CreateAdd(B.CreateZExt(T8Old, I128, "pf.t8.128"),
                                   B.CreateZExt(MulCNext, I128, "pf.mc.128"),
                                   "pf.t8.s");
  llvm::Value *T8Mid = B.CreateTrunc(T8Sum, I64, "pf.t8.m");
  llvm::Value *Extra = B.CreateTrunc(
      B.CreateLShr(T8Sum, llvm::ConstantInt::get(I128, 64), "pf.ex128"), I64,
      "pf.extra");
  B.CreateStore(T8Mid, T8P);

  llvm::Value *T0 = B.CreateLoad(I64, Idx64Ptr(Tmp, B.getInt32(0), "pf.t0.p"),
                                 "pf.t0");
  llvm::Value *MVal = B.CreateMul(T0, Ninv, "pf.m");
  llvm::Value *M128 = B.CreateZExt(MVal, I128, "pf.m128");
  llvm::Value *N0 = B.CreateLoad(I64, Idx64Ptr(NPtr, B.getInt32(0), "pf.n0.p"),
                                 "pf.n0");
  llvm::Value *R0 = B.CreateAdd(
      B.CreateZExt(T0, I128, "pf.t0.128"),
      B.CreateMul(M128, B.CreateZExt(N0, I128, "pf.n0.128"), "pf.mn0"),
      "pf.r0");
  llvm::Value *RCarry0 = B.CreateTrunc(
      B.CreateLShr(R0, llvm::ConstantInt::get(I128, 64), "pf.rc0.128"), I64,
      "pf.rc0");
  B.CreateBr(RedLoopBB);

  // Inner reduction loop: j = 1..7.
  B.SetInsertPoint(RedLoopBB);
  llvm::PHINode *RedJ = B.CreatePHI(I32, 2, "pf.rj");
  llvm::PHINode *RedC = B.CreatePHI(I64, 2, "pf.rc");
  RedJ->addIncoming(B.getInt32(1), RedPrepBB);
  RedC->addIncoming(RCarry0, RedPrepBB);
  llvm::Value *RTj =
      B.CreateLoad(I64, Idx64Ptr(Tmp, RedJ, "pf.rtj.p"), "pf.rtj");
  llvm::Value *RNj =
      B.CreateLoad(I64, Idx64Ptr(NPtr, RedJ, "pf.rnj.p"), "pf.rnj");
  llvm::Value *RProd =
      B.CreateMul(M128, B.CreateZExt(RNj, I128, "pf.rnj128"), "pf.rprod");
  llvm::Value *RSum1 =
      B.CreateAdd(RProd, B.CreateZExt(RTj, I128, "pf.rtj128"), "pf.rs1");
  llvm::Value *RSum =
      B.CreateAdd(RSum1, B.CreateZExt(RedC, I128, "pf.rc128"), "pf.rs");
  llvm::Value *RedJm1 = B.CreateSub(RedJ, B.getInt32(1), "pf.rjm1");
  B.CreateStore(B.CreateTrunc(RSum, I64, "pf.rlo"),
                Idx64Ptr(Tmp, RedJm1, "pf.rtm1.p"));
  llvm::Value *RedCNext = B.CreateTrunc(
      B.CreateLShr(RSum, llvm::ConstantInt::get(I128, 64), "pf.rhi128"), I64,
      "pf.rhi");
  llvm::Value *RedJNext = B.CreateAdd(RedJ, B.getInt32(1), "pf.rj.n");
  RedJ->addIncoming(RedJNext, RedLoopBB);
  RedC->addIncoming(RedCNext, RedLoopBB);
  B.CreateCondBr(B.CreateICmpEQ(RedJNext, B.getInt32(kPfLimbs), "pf.rdone"),
                 CiosLatchBB, RedLoopBB);

  // Store Tmp[7] and Tmp[8], advance CIOS i.
  B.SetInsertPoint(CiosLatchBB);
  llvm::Value *R8Sum = B.CreateAdd(B.CreateZExt(T8Mid, I128, "pf.r8t.128"),
                                   B.CreateZExt(RedCNext, I128, "pf.r8c.128"),
                                   "pf.r8s");
  B.CreateStore(B.CreateTrunc(R8Sum, I64, "pf.t7.new"),
                Idx64Ptr(Tmp, B.getInt32(kPfLimbs - 1), "pf.t7.p"));
  llvm::Value *RExtra = B.CreateTrunc(
      B.CreateLShr(R8Sum, llvm::ConstantInt::get(I128, 64), "pf.rex128"), I64,
      "pf.rex");
  B.CreateStore(B.CreateAdd(Extra, RExtra, "pf.t8.new"), T8P);
  llvm::Value *CiosNext = B.CreateAdd(CiosI, B.getInt32(1), "pf.ci.n");
  CiosI->addIncoming(CiosNext, CiosLatchBB);
  B.CreateCondBr(B.CreateICmpEQ(CiosNext, B.getInt32(kPfLimbs), "pf.cdone"),
                 SubPrepBB, CiosHeadBB);

  // Conditional subtraction Diff = Tmp[0..7] - N[0..7].
  B.SetInsertPoint(SubPrepBB);
  B.CreateBr(SubLoopBB);

  B.SetInsertPoint(SubLoopBB);
  llvm::PHINode *SubJ = B.CreatePHI(I32, 2, "pf.sj");
  llvm::PHINode *SubBw = B.CreatePHI(I64, 2, "pf.sbw");
  SubJ->addIncoming(B.getInt32(0), SubPrepBB);
  SubBw->addIncoming(llvm::ConstantInt::get(I64, 0), SubPrepBB);
  llvm::Value *STj =
      B.CreateLoad(I64, Idx64Ptr(Tmp, SubJ, "pf.stj.p"), "pf.stj");
  llvm::Value *SNj =
      B.CreateLoad(I64, Idx64Ptr(NPtr, SubJ, "pf.snj.p"), "pf.snj");
  llvm::Value *Sub1 = B.CreateSub(B.CreateZExt(STj, I128, "pf.st128"),
                                  B.CreateZExt(SNj, I128, "pf.sn128"), "pf.s1");
  llvm::Value *Sub2 =
      B.CreateSub(Sub1, B.CreateZExt(SubBw, I128, "pf.sb128"), "pf.s2");
  B.CreateStore(B.CreateTrunc(Sub2, I64, "pf.dj"),
                Idx64Ptr(Diff, SubJ, "pf.dj.p"));
  llvm::Value *SubBwNext = B.CreateTrunc(
      B.CreateLShr(Sub2, llvm::ConstantInt::get(I128, 127), "pf.sb127"), I64,
      "pf.sbn");
  llvm::Value *SubJNext = B.CreateAdd(SubJ, B.getInt32(1), "pf.sj.n");
  SubJ->addIncoming(SubJNext, SubLoopBB);
  SubBw->addIncoming(SubBwNext, SubLoopBB);
  B.CreateCondBr(B.CreateICmpEQ(SubJNext, B.getInt32(kPfLimbs), "pf.sdone"),
                 WbPrepBB, SubLoopBB);

  B.SetInsertPoint(WbPrepBB);
  llvm::Value *T8Fin = B.CreateLoad(I64, T8P, "pf.t8.fin");
  llvm::Value *TakeDiff = B.CreateICmpUGE(T8Fin, SubBwNext, "pf.takediff");
  B.CreateBr(WbLoopBB);

  // Branchless canonical writeback into Acc[0..7].
  B.SetInsertPoint(WbLoopBB);
  llvm::PHINode *WbJ = B.CreatePHI(I32, 2, "pf.wj");
  WbJ->addIncoming(B.getInt32(0), WbPrepBB);
  llvm::Value *WDj =
      B.CreateLoad(I64, Idx64Ptr(Diff, WbJ, "pf.wdj.p"), "pf.wdj");
  llvm::Value *WTj =
      B.CreateLoad(I64, Idx64Ptr(Tmp, WbJ, "pf.wtj.p"), "pf.wtj");
  llvm::Value *WVal = B.CreateSelect(TakeDiff, WDj, WTj, "pf.wval");
  B.CreateStore(WVal, Idx64Ptr(Acc, WbJ, "pf.wacc.p"));
  llvm::Value *WbJNext = B.CreateAdd(WbJ, B.getInt32(1), "pf.wj.n");
  WbJ->addIncoming(WbJNext, WbLoopBB);
  B.CreateCondBr(B.CreateICmpEQ(WbJNext, B.getInt32(kPfLimbs), "pf.wdone"),
                 BaseCheckBB, WbLoopBB);

  B.SetInsertPoint(BaseCheckBB);
  B.CreateCondBr(IsStep0, BaseCopyBB, ExpLatchBB);

  // On step 0, snapshot Base = Acc (= Pad * R mod N).
  B.SetInsertPoint(BaseCopyBB);
  llvm::PHINode *CpJ = B.CreatePHI(I32, 2, "pf.cpj");
  CpJ->addIncoming(B.getInt32(0), BaseCheckBB);
  llvm::Value *CpVal =
      B.CreateLoad(I64, Idx64Ptr(Acc, CpJ, "pf.cpa.p"), "pf.cpv");
  B.CreateStore(CpVal, Idx64Ptr(Base, CpJ, "pf.cpb.p"));
  llvm::Value *CpNext = B.CreateAdd(CpJ, B.getInt32(1), "pf.cpj.n");
  CpJ->addIncoming(CpNext, BaseCopyBB);
  B.CreateCondBr(B.CreateICmpEQ(CpNext, B.getInt32(kPfLimbs), "pf.cpdone"),
                 ExpLatchBB, BaseCopyBB);

  B.SetInsertPoint(ExpLatchBB);
  llvm::Value *StepNext = B.CreateAdd(Step, B.getInt32(1), "pf.step.n");
  Step->addIncoming(StepNext, ExpLatchBB);
  B.CreateCondBr(B.CreateICmpEQ(StepNext, B.getInt32(18), "pf.exp.done"),
                 CmpPrepBB, ExpHeadBB);

  // Constant-time limb equality check Acc[0..7] == Target[0..7].
  B.SetInsertPoint(CmpPrepBB);
  B.CreateBr(CmpLoopBB);

  B.SetInsertPoint(CmpLoopBB);
  llvm::PHINode *CmpJ = B.CreatePHI(I32, 2, "pf.qj");
  llvm::PHINode *CmpDiff = B.CreatePHI(I64, 2, "pf.qdiff");
  CmpJ->addIncoming(B.getInt32(0), CmpPrepBB);
  CmpDiff->addIncoming(llvm::ConstantInt::get(I64, 0), CmpPrepBB);
  llvm::Value *QAcc =
      B.CreateLoad(I64, Idx64Ptr(Acc, CmpJ, "pf.qa.p"), "pf.qa");
  llvm::Value *QTgt =
      B.CreateLoad(I64, Idx64Ptr(TgtPtr, CmpJ, "pf.qt.p"), "pf.qt");
  llvm::Value *QNextDiff = B.CreateOr(
      CmpDiff, B.CreateXor(QAcc, QTgt, "pf.qx"), "pf.qdn");
  llvm::Value *CmpJNext = B.CreateAdd(CmpJ, B.getInt32(1), "pf.qj.n");
  CmpJ->addIncoming(CmpJNext, CmpLoopBB);
  CmpDiff->addIncoming(QNextDiff, CmpLoopBB);
  B.CreateCondBr(B.CreateICmpEQ(CmpJNext, B.getInt32(kPfLimbs), "pf.qdone"),
                 RetBB, CmpLoopBB);

  B.SetInsertPoint(RetBB);
  B.CreateRet(
      B.CreateICmpEQ(QNextDiff, llvm::ConstantInt::get(I64, 0), "pf.eq"));
}

inline llvm::Function *getOrCreatePointFunctionHelper(llvm::Module &M,
                                                      bool &CreatedNew) {
  if (llvm::Function *Existing = M.getFunction(kPfHelperName)) {
    CreatedNew = false;
    return Existing;
  }
  llvm::LLVMContext &C = M.getContext();
  llvm::IntegerType *I1 = llvm::Type::getInt1Ty(C);
  llvm::IntegerType *I32 = llvm::Type::getInt32Ty(C);
  llvm::IntegerType *I64 = llvm::Type::getInt64Ty(C);
  llvm::PointerType *PtrTy = llvm::PointerType::get(C, 0);
  llvm::FunctionType *FnTy = llvm::FunctionType::get(I1, {I64, PtrTy}, false);
  llvm::Function *Fn = llvm::Function::Create(
      FnTy, llvm::GlobalValue::InternalLinkage, kPfHelperName, &M);
  Fn->setCallingConv(llvm::CallingConv::C);
  Fn->addFnAttr(llvm::Attribute::NoUnwind);
  Fn->addFnAttr(llvm::Attribute::WillReturn);
  Fn->addFnAttr(llvm::Attribute::NoInline);
  Fn->addFnAttr(llvm::Attribute::getWithMemoryEffects(
      C, llvm::MemoryEffects::argMemOnly(llvm::ModRefInfo::Ref)));
  Fn->addFnAttr("lyra.runtime");
  Fn->addParamAttr(1, llvm::Attribute::ReadOnly);
  Fn->addParamAttr(1, llvm::Attribute::NoAlias);
  Fn->addParamAttr(1, llvm::Attribute::NonNull);

  llvm::Argument *L0Arg = Fn->getArg(0);
  llvm::Argument *ParamsArg = Fn->getArg(1);
  L0Arg->setName("l0");
  ParamsArg->setName("params");

  llvm::ArrayType *Arr8 = llvm::ArrayType::get(I64, kPfLimbs);
  llvm::ArrayType *Arr9 = llvm::ArrayType::get(I64, kPfLimbs + 1);

  auto *EntryBB = llvm::BasicBlock::Create(C, "pf.entry", Fn);
  auto *PadLoopBB = llvm::BasicBlock::Create(C, "pf.pad.loop", Fn);
  auto *PadDoneBB = llvm::BasicBlock::Create(C, "pf.pad.done", Fn);

  llvm::IRBuilder<> B(EntryBB);
  llvm::AllocaInst *Pad = B.CreateAlloca(Arr8, nullptr, "pf.pad");
  llvm::AllocaInst *Base = B.CreateAlloca(Arr8, nullptr, "pf.base");
  llvm::AllocaInst *Acc = B.CreateAlloca(Arr8, nullptr, "pf.acc");
  llvm::AllocaInst *Tmp = B.CreateAlloca(Arr9, nullptr, "pf.tmp");
  llvm::AllocaInst *Diff = B.CreateAlloca(Arr8, nullptr, "pf.diff");

  auto Idx64Ptr = [&](llvm::Value *BasePtr, llvm::Value *Idx,
                      const char *Name) {
    return B.CreateInBoundsGEP(I64, BasePtr, Idx, Name);
  };

  llvm::Value *NPtr = ParamsArg;
  llvm::Value *Ninv =
      B.CreateLoad(I64, Idx64Ptr(ParamsArg, B.getInt32(8), "pf.ninv.p"),
                   "pf.ninv");
  llvm::Value *R2Ptr = Idx64Ptr(ParamsArg, B.getInt32(9), "pf.r2.p");
  llvm::Value *PadKPtr = Idx64Ptr(ParamsArg, B.getInt32(17), "pf.padk.p");
  llvm::Value *TgtPtr = Idx64Ptr(ParamsArg, B.getInt32(25), "pf.tgt.p");

  B.CreateStore(L0Arg, Idx64Ptr(Pad, B.getInt32(0), "pf.pad0"));
  B.CreateBr(PadLoopBB);

  // Pad[1..7] = splitmix chain over Pad[0..6] and PadK[0..7].
  B.SetInsertPoint(PadLoopBB);
  llvm::PHINode *PadI = B.CreatePHI(I32, 2, "pf.pi");
  llvm::PHINode *PadPrev = B.CreatePHI(I64, 2, "pf.pprev");
  PadI->addIncoming(B.getInt32(1), EntryBB);
  PadPrev->addIncoming(L0Arg, EntryBB);
  llvm::Value *PM =
      B.CreateXor(PadPrev, B.CreateLShr(PadPrev, llvm::ConstantInt::get(I64, 30)),
                  "pf.pm");
  llvm::Value *PKCur =
      B.CreateLoad(I64, Idx64Ptr(PadKPtr, PadI, "pf.pkc.p"), "pf.pkc");
  llvm::Value *PKPrev = B.CreateLoad(
      I64,
      Idx64Ptr(PadKPtr, B.CreateSub(PadI, B.getInt32(1), "pf.pi.m1"), "pf.pkp.p"),
      "pf.pkp");
  llvm::Value *PT = B.CreateAdd(B.CreateMul(PM, PKCur, "pf.ptm"), PKPrev, "pf.pt");
  llvm::Value *PVal =
      B.CreateXor(PT, B.CreateLShr(PT, llvm::ConstantInt::get(I64, 27)), "pf.pv");
  B.CreateStore(PVal, Idx64Ptr(Pad, PadI, "pf.pad.i"));
  llvm::Value *PadNext = B.CreateAdd(PadI, B.getInt32(1), "pf.pi.n");
  PadI->addIncoming(PadNext, PadLoopBB);
  PadPrev->addIncoming(PVal, PadLoopBB);
  B.CreateCondBr(B.CreateICmpEQ(PadNext, B.getInt32(kPfLimbs), "pf.pdone"),
                 PadDoneBB, PadLoopBB);

  B.SetInsertPoint(PadDoneBB);
  llvm::Value *Pad7P = Idx64Ptr(Pad, B.getInt32(kPfLimbs - 1), "pf.pad7.p");
  llvm::Value *Pad7Raw = B.CreateLoad(I64, Pad7P, "pf.pad7.r");
  llvm::Value *Pad7Clamp = B.CreateOr(
      B.CreateAnd(Pad7Raw, llvm::ConstantInt::get(I64, UINT64_C(0x3fffffffffffffff))),
      llvm::ConstantInt::get(I64, UINT64_C(0x4000000000000000)), "pf.pad7");
  B.CreateStore(Pad7Clamp, Pad7P);

  emitPfMontVerifyBody(B, C, Fn, Pad, Base, Acc, Tmp, Diff, PadDoneBB, NPtr,
                       Ninv, R2Ptr, TgtPtr);

  if (llvm::verifyFunction(*Fn, &llvm::errs())) {
    Fn->eraseFromParent();
    CreatedNew = false;
    return nullptr;
  }
  CreatedNew = true;
  return Fn;
}

// Exact byte-slice RSA-512 point-function helper:
//   i1 @__lyra_pf_memeq(ptr readonly nonnull %buf, i64 %len, ptr readonly noalias nonnull %params)
// Loads exactly %len bytes (`1 <= len <= 56`, alignment 1) into Pad[0..6] XOR
// PadK[0..6] with Pad[7] clamped into [2^62, 2^63), then checks
// MontExp(Pad, 65537, N) == Target with zero external libcalls.
inline llvm::Function *getOrCreatePointFunctionMemEqHelper(llvm::Module &M,
                                                            bool &CreatedNew) {
  if (llvm::Function *Existing = M.getFunction(kPfMemEqHelperName)) {
    CreatedNew = false;
    return Existing;
  }
  llvm::LLVMContext &C = M.getContext();
  llvm::IntegerType *I1 = llvm::Type::getInt1Ty(C);
  llvm::IntegerType *I8 = llvm::Type::getInt8Ty(C);
  llvm::IntegerType *I32 = llvm::Type::getInt32Ty(C);
  llvm::IntegerType *I64 = llvm::Type::getInt64Ty(C);
  llvm::PointerType *PtrTy = llvm::PointerType::get(C, 0);
  llvm::FunctionType *FnTy =
      llvm::FunctionType::get(I1, {PtrTy, I64, PtrTy}, false);
  llvm::Function *Fn = llvm::Function::Create(
      FnTy, llvm::GlobalValue::InternalLinkage, kPfMemEqHelperName, &M);
  Fn->setCallingConv(llvm::CallingConv::C);
  Fn->addFnAttr(llvm::Attribute::NoUnwind);
  Fn->addFnAttr(llvm::Attribute::WillReturn);
  Fn->addFnAttr(llvm::Attribute::NoInline);
  Fn->addFnAttr(llvm::Attribute::getWithMemoryEffects(
      C, llvm::MemoryEffects::argMemOnly(llvm::ModRefInfo::Ref)));
  Fn->addFnAttr("lyra.runtime");
  Fn->addParamAttr(0, llvm::Attribute::ReadOnly);
  Fn->addParamAttr(2, llvm::Attribute::ReadOnly);
  Fn->addParamAttr(2, llvm::Attribute::NoAlias);
  Fn->addParamAttr(2, llvm::Attribute::NonNull);

  llvm::Argument *BufArg = Fn->getArg(0);
  llvm::Argument *LenArg = Fn->getArg(1);
  llvm::Argument *ParamsArg = Fn->getArg(2);
  BufArg->setName("buf");
  LenArg->setName("len");
  ParamsArg->setName("params");

  llvm::ArrayType *Arr8 = llvm::ArrayType::get(I64, kPfLimbs);
  llvm::ArrayType *Arr9 = llvm::ArrayType::get(I64, kPfLimbs + 1);

  auto *EntryBB = llvm::BasicBlock::Create(C, "pf.m.entry", Fn);
  auto *InitLoopBB = llvm::BasicBlock::Create(C, "pf.m.init", Fn);
  auto *XorPrepBB = llvm::BasicBlock::Create(C, "pf.m.xprep", Fn);
  auto *XorLoopBB = llvm::BasicBlock::Create(C, "pf.m.xloop", Fn);
  auto *PadDoneBB = llvm::BasicBlock::Create(C, "pf.m.done", Fn);

  llvm::IRBuilder<> B(EntryBB);
  llvm::AllocaInst *Pad = B.CreateAlloca(Arr8, nullptr, "pf.pad");
  llvm::AllocaInst *Base = B.CreateAlloca(Arr8, nullptr, "pf.base");
  llvm::AllocaInst *Acc = B.CreateAlloca(Arr8, nullptr, "pf.acc");
  llvm::AllocaInst *Tmp = B.CreateAlloca(Arr9, nullptr, "pf.tmp");
  llvm::AllocaInst *Diff = B.CreateAlloca(Arr8, nullptr, "pf.diff");

  auto Idx64Ptr = [&](llvm::Value *BasePtr, llvm::Value *Idx,
                      const char *Name) {
    return B.CreateInBoundsGEP(I64, BasePtr, Idx, Name);
  };

  llvm::Value *NPtr = ParamsArg;
  llvm::Value *Ninv =
      B.CreateLoad(I64, Idx64Ptr(ParamsArg, B.getInt32(8), "pf.ninv.p"),
                   "pf.ninv");
  llvm::Value *R2Ptr = Idx64Ptr(ParamsArg, B.getInt32(9), "pf.r2.p");
  llvm::Value *PadKPtr = Idx64Ptr(ParamsArg, B.getInt32(17), "pf.padk.p");
  llvm::Value *TgtPtr = Idx64Ptr(ParamsArg, B.getInt32(25), "pf.tgt.p");
  B.CreateBr(InitLoopBB);

  // Copy PadK[0..7] into Pad[0..7].
  B.SetInsertPoint(InitLoopBB);
  llvm::PHINode *InitI = B.CreatePHI(I32, 2, "pf.mi");
  InitI->addIncoming(B.getInt32(0), EntryBB);
  llvm::Value *PK =
      B.CreateLoad(I64, Idx64Ptr(PadKPtr, InitI, "pf.mpk.p"), "pf.mpk");
  B.CreateStore(PK, Idx64Ptr(Pad, InitI, "pf.mpad.p"));
  llvm::Value *InitNext = B.CreateAdd(InitI, B.getInt32(1), "pf.mi.n");
  InitI->addIncoming(InitNext, InitLoopBB);
  B.CreateCondBr(B.CreateICmpEQ(InitNext, B.getInt32(kPfLimbs), "pf.midone"),
                 XorPrepBB, InitLoopBB);

  // Clamp Pad[7] into [2^62, 2^63) and clamp loop bound to <= 56 bytes.
  B.SetInsertPoint(XorPrepBB);
  llvm::Value *Pad7P = Idx64Ptr(Pad, B.getInt32(kPfLimbs - 1), "pf.mp7.p");
  llvm::Value *Pad7Raw = B.CreateLoad(I64, Pad7P, "pf.mp7.r");
  llvm::Value *Pad7Clamp = B.CreateOr(
      B.CreateAnd(Pad7Raw,
                  llvm::ConstantInt::get(I64, UINT64_C(0x3fffffffffffffff))),
      llvm::ConstantInt::get(I64, UINT64_C(0x4000000000000000)), "pf.mp7");
  B.CreateStore(Pad7Clamp, Pad7P);
  llvm::Value *MaxLen = llvm::ConstantInt::get(I64, kPfMaxMemEqBytes);
  llvm::Value *ClampedLen = B.CreateSelect(
      B.CreateICmpUGT(LenArg, MaxLen, "pf.mgt"), MaxLen, LenArg, "pf.mlen");
  B.CreateCondBr(
      B.CreateICmpEQ(ClampedLen, llvm::ConstantInt::get(I64, 0), "pf.mz"),
      PadDoneBB, XorLoopBB);

  // Bytewise little-endian XOR into Pad[0..6] (alignment 1, exact length).
  B.SetInsertPoint(XorLoopBB);
  llvm::PHINode *ByteI = B.CreatePHI(I64, 2, "pf.mb");
  ByteI->addIncoming(llvm::ConstantInt::get(I64, 0), XorPrepBB);
  llvm::Value *BytePtr = B.CreateInBoundsGEP(I8, BufArg, ByteI, "pf.mbp");
  llvm::LoadInst *ByteVal = B.CreateLoad(I8, BytePtr, "pf.mbv");
  ByteVal->setAlignment(llvm::Align(1));
  llvm::Value *Byte64 = B.CreateZExt(ByteVal, I64, "pf.mb64");
  llvm::Value *WIdx = B.CreateTrunc(
      B.CreateLShr(ByteI, llvm::ConstantInt::get(I64, 3), "pf.mws"), I32,
      "pf.mw");
  llvm::Value *Shift = B.CreateShl(
      B.CreateAnd(ByteI, llvm::ConstantInt::get(I64, 7), "pf.mbo"),
      llvm::ConstantInt::get(I64, 3), "pf.msh");
  llvm::Value *Shifted = B.CreateShl(Byte64, Shift, "pf.mval");
  llvm::Value *WP = Idx64Ptr(Pad, WIdx, "pf.mwp");
  llvm::Value *OldW = B.CreateLoad(I64, WP, "pf.mow");
  B.CreateStore(B.CreateXor(OldW, Shifted, "pf.mnw"), WP);
  llvm::Value *ByteNext =
      B.CreateAdd(ByteI, llvm::ConstantInt::get(I64, 1), "pf.mb.n");
  ByteI->addIncoming(ByteNext, XorLoopBB);
  B.CreateCondBr(B.CreateICmpEQ(ByteNext, ClampedLen, "pf.mbdone"), PadDoneBB,
                 XorLoopBB);

  B.SetInsertPoint(PadDoneBB);
  emitPfMontVerifyBody(B, C, Fn, Pad, Base, Acc, Tmp, Diff, PadDoneBB, NPtr,
                       Ninv, R2Ptr, TgtPtr);

  if (llvm::verifyFunction(*Fn, &llvm::errs())) {
    Fn->eraseFromParent();
    CreatedNew = false;
    return nullptr;
  }
  CreatedNew = true;
  return Fn;
}

} // namespace lyra
#endif
