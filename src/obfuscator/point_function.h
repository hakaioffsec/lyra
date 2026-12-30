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
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/Metadata.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/NoFolder.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Support/ModRef.h"
#include "llvm/Support/raw_ostream.h"

#include <array>
#include <cstdint>
#include <string>

namespace lyra {

constexpr unsigned kPfLimbs = 8;
constexpr unsigned kPfTableWords = 33; // N[8], Ninv[1], R2[8], PadK[8], Target[8]
constexpr unsigned kPfDynEqTableWords =
    41; // N[8], Ninv[1], OneM[8], G1M[8], G2M[8], GInv64M[8]
constexpr unsigned kPfMinMemEqBytes = 4;
constexpr unsigned kPfMaxMemEqBytes = 56;
constexpr unsigned kPfMaxChainedMemEqBytes = 128;
constexpr const char *kPfHelperName = "__lyra_pf_check";
constexpr const char *kPfMidHelperName = "__lyra_pf_mid64";
constexpr const char *kPfMemEqHelperName = "__lyra_pf_memeq";
constexpr const char *kPfDynEqHelperName = "__lyra_pf_dyneq";
constexpr const char *kPfDynEqSpnHelperName = "__lyra_pf_dyneq_spn";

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

inline bool pfIsContiguousOnes(uint64_t X) {
  if (X == 0)
    return false;
  uint64_t Low = X & (UINT64_C(0) - X);
  uint64_t Shifted = X + Low;
  return (Shifted & (Shifted - UINT64_C(1))) == 0;
}

inline bool pfEligibleConstant(unsigned Width, uint64_t Value) {
  if (Width != 32 && Width != 64)
    return false;
  uint64_t Mask = Width == 64 ? ~UINT64_C(0) : UINT64_C(0xffffffff);
  uint64_t V = Value & Mask;
  uint64_t NegV = (UINT64_C(0) - V) & Mask;
  if (V <= UINT64_C(255) || NegV <= UINT64_C(255))
    return false;
  // Reject trivial structural bitmasks (e.g. single-bit flags, `0xff << 32`,
  // `isize::MAX`) and 64-bit sign-tagged pointer/enum niches (e.g.
  // `0x8000_0000_0000_0003` used by Rust `std::io::Error` / `tokio` tags) so
  // bounded RSA-512 point-function slots are not wasted on runtime tag checks.
  uint64_t InvV = (~V) & Mask;
  if (pfIsContiguousOnes(V) || pfIsContiguousOnes(InvV) ||
      pfIsContiguousOnes(NegV))
    return false;
  if (Width == 64) {
    if ((V >> 56) != 0 && (V & UINT64_C(0x00ffffffffffff00)) == 0)
      return false;
    if ((NegV >> 56) != 0 && (NegV & UINT64_C(0x00ffffffffffff00)) == 0)
      return false;
  }
  return true;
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

inline uint64_t pfGcd64(uint64_t A, uint64_t B) {
  while (B != 0) {
    uint64_t T = A % B;
    A = B;
    B = T;
  }
  return A;
}

inline uint32_t pfMod256ByU32(const std::array<uint64_t, 4> &V, uint32_t M) {
  uint64_t Rem = 0;
  const uint64_t Mod = M;
  for (int I = 3; I >= 0; --I) {
    const uint64_t Hi = V[I] >> 32;
    const uint64_t Lo = V[I] & UINT64_C(0xFFFFFFFF);
    Rem = ((Rem << 32) | Hi) % Mod;
    Rem = ((Rem << 32) | Lo) % Mod;
  }
  return static_cast<uint32_t>(Rem);
}

inline bool pfCoprimeToMinus1(const std::array<uint64_t, 4> &P, uint32_t Exp) {
  std::array<uint64_t, 4> Pm1 = P;
  Pm1[0] -= UINT64_C(1); // P is always odd >= 3.
  return pfGcd64(Exp, pfMod256ByU32(Pm1, Exp)) == UINT64_C(1);
}

inline std::array<uint64_t, 4> pfGeneratePrime256(PfCsprng &Rng,
                                                  uint32_t Exp = 65537u) {
  auto Draw = [&]() {
    std::array<uint64_t, 4> P{};
    for (unsigned I = 0; I != 4; ++I)
      P[I] = Rng.nextU64();
    P[3] |= (UINT64_C(3) << 62);
    P[0] |= UINT64_C(1);
    return P;
  };
  auto P = Draw();
  while (!pfCoprimeToMinus1(P, Exp) || !pfIsProbablePrime256(P, Rng)) {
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

// Per-helper polymorphic RSA-512 exponent & parameter-table geometry.
// Destroys fixed `e = 65537` (`step == 17/18`) and fixed `33 * u64` (`264 B`)
// open-source fingerprints while preserving exact RSA-512 CRT bijectivity.
struct PfLayout {
  uint32_t Exp = 16385u;
  uint32_t TotalSteps = 16u;
  uint32_t MulBaseMask = (1u << 15);
  uint32_t TableWords = 34u;
  uint32_t OffN = 0u;
  uint32_t OffNinv = 8u;
  uint32_t OffR2 = 9u;
  uint32_t OffPadK = 17u;
  uint32_t OffTarget = 25u;
  uint64_t MatchToken = UINT64_C(0x51a7c93d82b4d6e3);
  uint64_t MissToken = UINT64_C(0x9e21b47f3c8d6a15);
  uint64_t MidMask = UINT64_C(0x73c5a18e49b2f60d);
  uint64_t MidMul = UINT64_C(0xd1b54a32d192ed03);
};

inline PfLayout pfDeriveLayout(uint64_t Seed, uint64_t DomainTag) {
  PfCsprng Rng = PfCsprng::derive("lyra.pf.lay.v1", Seed, DomainTag, 0);
  // Choose top exponent bit K in {13, 14, 17, 18} and optional middle bit J in
  // [2..K-2], skipping TotalSteps in {17, 18} so neither `cmp #17` nor `cmp #18`
  // collides with legacy fixed `e = 65537` (`TotalSteps ∈ {15, 16, 19, 20, 21}`).
  static constexpr uint32_t kTopBits[4] = {13u, 14u, 17u, 18u};
  uint32_t K = kTopBits[Rng.nextU64() % 4u];
  uint32_t J = 0u;
  if ((Rng.nextU64() & 1u) != 0u) {
    uint32_t CandJ = 2u + static_cast<uint32_t>(Rng.nextU64() % (K - 3u));
    uint32_t CandSteps = 1u + K + 2u;
    if (CandSteps != 17u && CandSteps != 18u)
      J = CandJ;
  }
  uint32_t Exp = (1u << K) | (J != 0u ? (1u << J) : 0u) | 1u;
  // Build flat Montgomery multiplication step schedule:
  //   Step 0: Acc = MontMul(Pad, R2); Base = Acc
  //   For Bit = K-1 down to 0:
  //     square step (bit = 0)
  //     if ((Exp >> Bit) & 1): mul-by-Base step (bit = 1)
  uint32_t Step = 1u;
  uint32_t Mask = 0u;
  for (int Bit = static_cast<int>(K) - 1; Bit >= 0; --Bit) {
    ++Step; // square
    if ((Exp >> static_cast<unsigned>(Bit)) & 1u) {
      Mask |= (1u << Step);
      ++Step; // mul by Base
    }
  }
  // Permute the 5 logical blocks {N(8), Ninv(1), R2(8), PadK(8), Target(8)}
  // interleaved with PadWords in [1..7] decoy u64 words -> 34..40 words (272..320 B).
  uint32_t PadWords = 1u + static_cast<uint32_t>(Rng.nextU64() % 7u);
  uint32_t BlockOrder[5] = {0u, 1u, 2u, 3u, 4u};
  for (unsigned I = 5; I > 1; --I) {
    unsigned SwapIdx = static_cast<unsigned>(Rng.nextU64() % I);
    std::swap(BlockOrder[I - 1], BlockOrder[SwapIdx]);
  }
  static constexpr uint32_t kBlockLens[5] = {kPfLimbs, 1u, kPfLimbs, kPfLimbs, kPfLimbs};
  uint32_t Offs[5] = {};
  uint32_t Cursor = 0u;
  for (unsigned Attempt = 0; Attempt != 16u; ++Attempt) {
    uint32_t Gaps[6] = {};
    for (uint32_t P = 0; P != PadWords; ++P)
      ++Gaps[Rng.nextU64() % 6u];
    Cursor = Gaps[0];
    bool HitNine = false;
    for (unsigned I = 0; I != 5; ++I) {
      unsigned Bid = BlockOrder[I];
      Offs[Bid] = Cursor;
      if (kBlockLens[Bid] == kPfLimbs && (Cursor == 9u || Cursor == 10u))
        HitNine = true;
      Cursor += kBlockLens[Bid] + Gaps[I + 1];
    }
    if (!HitNine)
      break;
    std::swap(BlockOrder[0], BlockOrder[1 + (Attempt % 4u)]);
  }
  PfLayout L;
  L.Exp = Exp;
  L.TotalSteps = Step;
  L.MulBaseMask = Mask;
  L.TableWords = Cursor;
  L.OffN = Offs[0];
  L.OffNinv = Offs[1];
  L.OffR2 = Offs[2];
  L.OffPadK = Offs[3];
  L.OffTarget = Offs[4];
  L.MatchToken = Rng.nextU64() | UINT64_C(1);
  L.MissToken = Rng.nextU64() | UINT64_C(1);
  if (L.MissToken == L.MatchToken)
    L.MissToken ^= UINT64_C(0x55a3c9e17b2d4f08);
  L.MidMask = Rng.nextU64() | UINT64_C(1);
  L.MidMul = Rng.nextU64() | UINT64_C(1);
  if (L.MidMul == UINT64_C(1) || L.MidMul == UINT64_C(0x9e3779b97f4a7c15))
    L.MidMul ^= UINT64_C(0x632be59bd9b4e018);
  return L;
}

inline void pfAttachLayout(llvm::Function *Fn, const PfLayout &L) {
  llvm::LLVMContext &C = Fn->getContext();
  llvm::IntegerType *I32 = llvm::Type::getInt32Ty(C);
  llvm::IntegerType *I64 = llvm::Type::getInt64Ty(C);
  auto M32 = [&](uint32_t V) -> llvm::Metadata * {
    return llvm::ConstantAsMetadata::get(llvm::ConstantInt::get(I32, V));
  };
  auto M64 = [&](uint64_t V) -> llvm::Metadata * {
    return llvm::ConstantAsMetadata::get(llvm::ConstantInt::get(I64, V));
  };
  llvm::Metadata *Vals[13] = {
      M32(L.Exp),        M32(L.TotalSteps), M32(L.MulBaseMask),
      M32(L.TableWords), M32(L.OffN),       M32(L.OffNinv),
      M32(L.OffR2),      M32(L.OffPadK),    M32(L.OffTarget),
      M64(L.MatchToken), M64(L.MissToken),  M64(L.MidMask),
      M64(L.MidMul),
  };
  Fn->setMetadata("lyra.pf.cfg", llvm::MDNode::get(C, Vals));
}

inline PfLayout pfReadLayout(const llvm::Function *Fn) {
  PfLayout L;
  if (!Fn)
    return L;
  llvm::MDNode *MD = Fn->getMetadata("lyra.pf.cfg");
  if (!MD || (MD->getNumOperands() != 9 && MD->getNumOperands() != 11 &&
              MD->getNumOperands() != 12 && MD->getNumOperands() != 13))
    return L;
  auto R64 = [&](unsigned Idx) -> uint64_t {
    if (auto *CM = llvm::dyn_cast<llvm::ConstantAsMetadata>(MD->getOperand(Idx)))
      if (auto *CI = llvm::dyn_cast<llvm::ConstantInt>(CM->getValue()))
        return CI->getZExtValue();
    return 0u;
  };
  L.Exp = static_cast<uint32_t>(R64(0));
  L.TotalSteps = static_cast<uint32_t>(R64(1));
  L.MulBaseMask = static_cast<uint32_t>(R64(2));
  L.TableWords = static_cast<uint32_t>(R64(3));
  L.OffN = static_cast<uint32_t>(R64(4));
  L.OffNinv = static_cast<uint32_t>(R64(5));
  L.OffR2 = static_cast<uint32_t>(R64(6));
  L.OffPadK = static_cast<uint32_t>(R64(7));
  L.OffTarget = static_cast<uint32_t>(R64(8));
  if (MD->getNumOperands() >= 11) {
    L.MatchToken = R64(9);
    L.MissToken = R64(10);
  }
  if (MD->getNumOperands() >= 12) {
    L.MidMask = R64(11);
  }
  if (MD->getNumOperands() == 13) {
    L.MidMul = R64(12);
  }
  return L;
}

// Target-aware caller-saved scratch scrubber immediately before `ret` in
// `@__lyra_pf_check` and `@__lyra_pf_memeq`: preserves the keyed 64-bit return
// token in `{rax}` (x86-64) or `{x0}` (AArch64) while zeroing dead volatile
// scratch registers so a `ret` breakpoint cannot inspect `QNextDiff` or `Eq`.
inline llvm::Value *emitPfScalarRetScrubber(llvm::IRBuilder<> &B,
                                            llvm::Module &M,
                                            llvm::Value *RetVal) {
  std::string Triple = M.getTargetTriple().str();
  const bool IsX86_64 = Triple.rfind("x86_64", 0) == 0 ||
                        Triple.rfind("amd64", 0) == 0;
  const bool IsArm64 = Triple.rfind("aarch64", 0) == 0 ||
                       Triple.rfind("arm64", 0) == 0;
  if (!IsX86_64 && !IsArm64)
    return RetVal;
  const bool IsWin = Triple.find("windows") != std::string::npos ||
                     Triple.find("win32") != std::string::npos ||
                     Triple.find("mingw") != std::string::npos;
  const char *AsmStr = nullptr;
  const char *Constraints = nullptr;
  if (IsX86_64) {
    if (IsWin) {
      AsmStr = "xorl %ecx, %ecx\n\t"
               "xorl %edx, %edx\n\t"
               "xorl %r8d, %r8d\n\t"
               "xorl %r9d, %r9d\n\t"
               "xorl %r10d, %r10d\n\t"
               "xorl %r11d, %r11d";
      Constraints = "={rax},0,~{rcx},~{rdx},~{r8},~{r9},~{r10},~{r11},~{cc}";
    } else {
      AsmStr = "xorl %ecx, %ecx\n\t"
               "xorl %edx, %edx\n\t"
               "xorl %esi, %esi\n\t"
               "xorl %edi, %edi\n\t"
               "xorl %r8d, %r8d\n\t"
               "xorl %r9d, %r9d\n\t"
               "xorl %r10d, %r10d\n\t"
               "xorl %r11d, %r11d";
      Constraints =
          "={rax},0,~{rcx},~{rdx},~{rsi},~{rdi},~{r8},~{r9},~{r10},~{r11},~{cc}";
    }
  } else {
    AsmStr = "mov x1, xzr\n\t"
             "mov x2, xzr\n\t"
             "mov x3, xzr\n\t"
             "mov x4, xzr\n\t"
             "mov x5, xzr\n\t"
             "mov x6, xzr\n\t"
             "mov x7, xzr\n\t"
             "mov x8, xzr\n\t"
             "mov x9, xzr\n\t"
             "mov x10, xzr\n\t"
             "mov x11, xzr\n\t"
             "mov x12, xzr\n\t"
             "mov x13, xzr\n\t"
             "mov x14, xzr\n\t"
             "mov x15, xzr";
    Constraints = "={x0},0,~{x1},~{x2},~{x3},~{x4},~{x5},~{x6},~{x7},~{x8},"
                  "~{x9},~{x10},~{x11},~{x12},~{x13},~{x14},~{x15}";
  }
  llvm::Type *I64 = RetVal->getType();
  llvm::FunctionType *FT = llvm::FunctionType::get(I64, {I64}, false);
  llvm::InlineAsm *IA =
      llvm::InlineAsm::get(FT, AsmStr, Constraints, /*hasSideEffects=*/false);
  llvm::CallInst *CI = B.CreateCall(FT, IA, {RetVal}, "pf.ret.scrub");
  CI->setDoesNotAccessMemory();
  CI->setDoesNotThrow();
  CI->addFnAttr(llvm::Attribute::WillReturn);
  return CI;
}

// Emits a keyed `@__lyra_pf_check` or `@__lyra_pf_memeq` call returning `i1`
// decoded from the returned 64-bit keyed token without exposing `MatchToken`
// as an unblinded immediate or leaking a bare `0`/`1` boolean in `%eax`.
inline llvm::Value *emitPfPairRetScrubber(llvm::IRBuilder<> &B,
                                          llvm::Module &M,
                                          llvm::Value *KeyedTok,
                                          llvm::Value *KeyedMid) {
  llvm::LLVMContext &C = M.getContext();
  llvm::Type *I64 = KeyedTok->getType();
  llvm::StructType *PairTy = llvm::StructType::get(C, {I64, I64});
  std::string Triple = M.getTargetTriple().str();
  const bool IsX86_64 = Triple.rfind("x86_64", 0) == 0 ||
                        Triple.rfind("amd64", 0) == 0;
  const bool IsArm64 = Triple.rfind("aarch64", 0) == 0 ||
                       Triple.rfind("arm64", 0) == 0;
  const bool IsWin = Triple.find("windows") != std::string::npos ||
                     Triple.find("win32") != std::string::npos ||
                     Triple.find("mingw") != std::string::npos;
  if (IsX86_64 && !IsWin) {
    const char *AsmStr = "xorl %ecx, %ecx\n\t"
                         "xorl %esi, %esi\n\t"
                         "xorl %edi, %edi\n\t"
                         "xorl %r8d, %r8d\n\t"
                         "xorl %r9d, %r9d\n\t"
                         "xorl %r10d, %r10d\n\t"
                         "xorl %r11d, %r11d";
    const char *Constraints =
        "={rax},={rdx},0,1,~{rcx},~{rsi},~{rdi},~{r8},~{r9},~{r10},~{r11},~{cc}";
    llvm::FunctionType *FT = llvm::FunctionType::get(PairTy, {I64, I64}, false);
    llvm::InlineAsm *IA =
        llvm::InlineAsm::get(FT, AsmStr, Constraints, /*hasSideEffects=*/false);
    llvm::CallInst *CI = B.CreateCall(FT, IA, {KeyedTok, KeyedMid}, "pf.ret.scrub");
    CI->setDoesNotAccessMemory();
    CI->setDoesNotThrow();
    CI->addFnAttr(llvm::Attribute::WillReturn);
    return CI;
  }
  if (IsArm64) {
    const char *AsmStr = "mov x2, xzr\n\t"
                         "mov x3, xzr\n\t"
                         "mov x4, xzr\n\t"
                         "mov x5, xzr\n\t"
                         "mov x6, xzr\n\t"
                         "mov x7, xzr\n\t"
                         "mov x8, xzr\n\t"
                         "mov x9, xzr\n\t"
                         "mov x10, xzr\n\t"
                         "mov x11, xzr\n\t"
                         "mov x12, xzr\n\t"
                         "mov x13, xzr\n\t"
                         "mov x14, xzr\n\t"
                         "mov x15, xzr";
    const char *Constraints =
        "={x0},={x1},0,1,~{x2},~{x3},~{x4},~{x5},~{x6},~{x7},~{x8},"
        "~{x9},~{x10},~{x11},~{x12},~{x13},~{x14},~{x15}";
    llvm::FunctionType *FT = llvm::FunctionType::get(PairTy, {I64, I64}, false);
    llvm::InlineAsm *IA =
        llvm::InlineAsm::get(FT, AsmStr, Constraints, /*hasSideEffects=*/false);
    llvm::CallInst *CI = B.CreateCall(FT, IA, {KeyedTok, KeyedMid}, "pf.ret.scrub");
    CI->setDoesNotAccessMemory();
    CI->setDoesNotThrow();
    CI->addFnAttr(llvm::Attribute::WillReturn);
    return CI;
  }
  llvm::Value *ScrubTok =
      IsX86_64 ? emitPfScalarRetScrubber(B, M, KeyedTok) : KeyedTok;
  llvm::Value *P0 = B.CreateInsertValue(llvm::PoisonValue::get(PairTy),
                                        ScrubTok, {0}, "pf.pair.0");
  return B.CreateInsertValue(P0, KeyedMid, {1}, "pf.pair.1");
}

inline llvm::Value *pfCallAndDecodeToken(llvm::IRBuilder<> &B,
                                         llvm::Function *HelperFn,
                                         llvm::ArrayRef<llvm::Value *> BaseArgs,
                                         llvm::Value *LiveEntropy,
                                         uint64_t SiteSeed, bool CanBarrier,
                                         const char *Name,
                                         llvm::Value **OutMidDigest = nullptr) {
  llvm::LLVMContext &C = HelperFn->getContext();
  llvm::IntegerType *I64 = llvm::Type::getInt64Ty(C);
  const PfLayout Layout = pfReadLayout(HelperFn);
  PfCsprng Rng = PfCsprng::derive("lyra.pf.rk.v1", SiteSeed, Layout.MatchToken, 0);
  uint64_t MulC = Rng.nextU64() | UINT64_C(1);
  uint64_t SaltC = Rng.nextU64() | UINT64_C(1);
  uint64_t BlindC = Rng.nextU64() | UINT64_C(1);
  uint64_t MidBlindC = Rng.nextU64() | UINT64_C(1);
  llvm::Value *Ent64 = LiveEntropy ? LiveEntropy : llvm::ConstantInt::get(I64, 0);
  if (Ent64->getType()->isPointerTy()) {
    Ent64 = B.CreatePtrToInt(Ent64, I64, "pf.rk.pi");
  } else if (Ent64->getType() != I64) {
    Ent64 = B.CreateZExtOrTrunc(Ent64, I64, "pf.rk.z");
  }
  llvm::Value *RkMix = B.CreateXor(
      B.CreateMul(Ent64, llvm::ConstantInt::get(I64, MulC), "pf.rk.m"),
      llvm::ConstantInt::get(I64, SaltC), "pf.rk.x");
  llvm::Value *RetKey = RkMix;
  llvm::Value *MatchMaskVal = llvm::ConstantInt::get(I64, Layout.MatchToken);
  llvm::Value *MidMaskVal = llvm::ConstantInt::get(I64, Layout.MidMask);
  if (CanBarrier) {
    llvm::FunctionType *BarTy = llvm::FunctionType::get(I64, {I64}, false);
    llvm::InlineAsm *Bar = llvm::InlineAsm::get(BarTy, "", "=r,0", false);
    llvm::CallInst *RkBar = B.CreateCall(BarTy, Bar, {RkMix}, "pf.rk.b");
    RkBar->setDoesNotAccessMemory();
    RkBar->setDoesNotThrow();
    RkBar->addFnAttr(llvm::Attribute::WillReturn);
    RetKey = RkBar;
    llvm::CallInst *MmBar = B.CreateCall(
        BarTy, Bar, {llvm::ConstantInt::get(I64, Layout.MatchToken ^ BlindC)},
        "pf.mm.b");
    MmBar->setDoesNotAccessMemory();
    MmBar->setDoesNotThrow();
    MmBar->addFnAttr(llvm::Attribute::WillReturn);
    MatchMaskVal = B.CreateXor(MmBar, llvm::ConstantInt::get(I64, BlindC),
                               "pf.mm");
    if (OutMidDigest) {
      llvm::CallInst *MdBar = B.CreateCall(
          BarTy, Bar, {llvm::ConstantInt::get(I64, Layout.MidMask ^ MidBlindC)},
          "pf.mdm.b");
      MdBar->setDoesNotAccessMemory();
      MdBar->setDoesNotThrow();
      MdBar->addFnAttr(llvm::Attribute::WillReturn);
      MidMaskVal = B.CreateXor(MdBar, llvm::ConstantInt::get(I64, MidBlindC),
                               "pf.mdm");
    }
  }
  llvm::SmallVector<llvm::Value *, 4> CallArgs(BaseArgs.begin(), BaseArgs.end());
  CallArgs.push_back(RetKey);
  llvm::CallInst *Pair = B.CreateCall(HelperFn, CallArgs, "pf.pair");
  Pair->setCallingConv(HelperFn->getCallingConv());
  llvm::Value *Tok = B.CreateExtractValue(Pair, {0}, "pf.tok");
  if (OutMidDigest) {
    llvm::Value *KeyedMid = B.CreateExtractValue(Pair, {1}, "pf.mid.k");
    llvm::Value *Unkey = B.CreateXor(RetKey, MidMaskVal, "pf.mid.uk");
    *OutMidDigest = B.CreateXor(KeyedMid, Unkey, "pf.mid");
  }
  llvm::Value *ExpectTok = B.CreateXor(RetKey, MatchMaskVal, "pf.exp");
  return B.CreateICmpEQ(Tok, ExpectTok, Name);
}

inline uint32_t pfMidSnapshotStep(uint32_t TotalSteps) {
  // Keep MidStep >= 13 full 512-bit Montgomery steps while avoiding 17 and 18
  // so the helper never emits a legacy RSA-65537 `cmp #17`/`cmp #18` fingerprint.
  uint32_t Mid = TotalSteps >= 3u ? (TotalSteps - 2u) : 1u;
  if (Mid == 17u || Mid == 18u)
    Mid = 15u;
  return Mid;
}

inline std::array<uint64_t, kPfLimbs>
pfMontExpSchedule(const std::array<uint64_t, kPfLimbs> &Pad,
                  const std::array<uint64_t, kPfLimbs> &N, uint64_t Ninv,
                  const std::array<uint64_t, kPfLimbs> &R2,
                  uint32_t TotalSteps, uint32_t MulBaseMask,
                  uint64_t *OutMidDigest = nullptr,
                  uint64_t MidMul = UINT64_C(0xd1b54a32d192ed03)) {
  auto Base = pfMontMul<kPfLimbs>(Pad, R2, N, Ninv);
  auto Acc = Base;
  uint64_t MidDigest = 0u;
  const uint32_t MidStep = pfMidSnapshotStep(TotalSteps);
  for (uint32_t Step = 1u; Step != TotalSteps; ++Step) {
    if ((MulBaseMask >> Step) & 1u)
      Acc = pfMontMul<kPfLimbs>(Acc, Base, N, Ninv);
    else
      Acc = pfMontMul<kPfLimbs>(Acc, Acc, N, Ninv);
    if (Step == MidStep) {
      // Snapshot Mont(Pad^m mod N) at MidStep >= 13 (never stored in ParamGV).
      // Recovering MidDigest from Target = Pad^e mod N requires RSA root
      // inversion mod N, while testing any candidate x forces >= 13 full
      // 512-bit Montgomery multiplications.
      uint64_t Fold = 0u;
      for (unsigned J = 0u; J != kPfLimbs; ++J)
        Fold = (Fold * MidMul) ^ Acc[J];
      MidDigest = Fold;
    }
  }
  if (OutMidDigest)
    *OutMidDigest = MidDigest;
  return Acc;
}

inline void pfBuildParams(const llvm::Function *HelperFn, uint64_t TargetConst,
                          uint64_t &Seed, uint64_t &OutP0,
                          llvm::SmallVectorImpl<uint64_t> &OutTable,
                          uint64_t *OutMidDigest = nullptr) {
  const PfLayout L = pfReadLayout(HelperFn);
  // Derive cryptographically independent 256-bit SHA-256 CSPRNG streams:
  // - PrimeRng binds TargetConst so even knowing caller Seed cannot reproduce
  //   p, q without already knowing TargetConst.
  // - PadRng is domain-separated from PrimeRng, so emitted .rodata PadK / P0
  //   constants leak zero state about p, q or caller Seed.
  // - Caller Seed is advanced one-way via SHA-256 to sever downstream state.
  PfCsprng PrimeRng =
      PfCsprng::derive("lyra.pf.prime.v1", Seed, TargetConst, L.Exp);
  PfCsprng PadRng = PfCsprng::derive("lyra.pf.pad.v1", Seed, L.Exp, 0);
  PfCsprng AdvRng = PfCsprng::derive("lyra.pf.adv.v1", Seed, 0, 0);
  Seed = AdvRng.nextU64();

  auto P = pfGeneratePrime256(PrimeRng, L.Exp);
  auto Q = pfGeneratePrime256(PrimeRng, L.Exp);
  while (Q == P ||
         (P[3] > Q[3] ? (P[3] - Q[3]) : (Q[3] - P[3])) < (UINT64_C(1) << 32)) {
    Q = pfGeneratePrime256(PrimeRng, L.Exp);
  }
  auto N = pfMul4x4To8(P, Q);
  uint64_t Ninv = pfMontInv(N[0]);
  auto R2 = pfComputeR2<kPfLimbs>(N);
  OutP0 = PadRng.nextU64() | UINT64_C(1);
  std::array<uint64_t, kPfLimbs> PadK{};
  for (unsigned I = 0; I != kPfLimbs; ++I)
    PadK[I] = PadRng.nextU64() | (I == 0 ? UINT64_C(0) : UINT64_C(1));
  auto Pad = pfPad(TargetConst ^ OutP0, PadK);
  auto Target = pfMontExpSchedule(Pad, N, Ninv, R2, L.TotalSteps, L.MulBaseMask,
                                  OutMidDigest, L.MidMul);
  OutTable.resize(L.TableWords);
  for (uint32_t W = 0; W != L.TableWords; ++W)
    OutTable[W] = PadRng.nextU64();
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[L.OffN + I] = N[I];
  OutTable[L.OffNinv] = Ninv;
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[L.OffR2 + I] = R2[I];
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[L.OffPadK + I] = PadK[I];
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[L.OffTarget + I] = Target[I];
}

// Builds RSA-512 point-function parameters for an exact byte-slice equality
// check on `Bytes[0..Len)` (`4 <= Len <= 56`, i.e., up to 448 bits packed
// directly into limbs 0..6, leaving limb 7 fixed in [2^62, 2^63) so Pad < N
// is strictly injective with mathematically zero false positives).
inline void pfBuildMemEqParams(const llvm::Function *HelperFn,
                               const uint8_t *Bytes, size_t Len, uint64_t &Seed,
                               llvm::SmallVectorImpl<uint64_t> &OutTable,
                               uint64_t *OutMidDigest = nullptr) {
  const PfLayout L = pfReadLayout(HelperFn);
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

  PfCsprng PrimeRng = PfCsprng::derive("lyra.pf.mprm.v1", Seed, D0, D1 ^ L.Exp);
  PfCsprng PadRng = PfCsprng::derive("lyra.pf.mpad.v1", Seed, L.Exp, 0);
  PfCsprng AdvRng = PfCsprng::derive("lyra.pf.madv.v1", Seed, 0, 0);
  Seed = AdvRng.nextU64();

  auto P = pfGeneratePrime256(PrimeRng, L.Exp);
  auto Q = pfGeneratePrime256(PrimeRng, L.Exp);
  while (Q == P ||
         (P[3] > Q[3] ? (P[3] - Q[3]) : (Q[3] - P[3])) < (UINT64_C(1) << 32)) {
    Q = pfGeneratePrime256(PrimeRng, L.Exp);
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
  auto Target = pfMontExpSchedule(Pad, N, Ninv, R2, L.TotalSteps, L.MulBaseMask,
                                  OutMidDigest, L.MidMul);
  OutTable.resize(L.TableWords);
  for (uint32_t W = 0; W != L.TableWords; ++W)
    OutTable[W] = PadRng.nextU64();
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[L.OffN + I] = N[I];
  OutTable[L.OffNinv] = Ninv;
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[L.OffR2 + I] = R2[I];
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[L.OffPadK + I] = PadK[I];
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[L.OffTarget + I] = Target[I];
}

inline llvm::GlobalVariable *
pfCreateParamGlobal(llvm::Module &M, const llvm::Twine &Name,
                    llvm::ArrayRef<uint64_t> Table) {
  llvm::LLVMContext &C = M.getContext();
  llvm::IntegerType *I64 = llvm::Type::getInt64Ty(C);
  llvm::ArrayType *ArrTy = llvm::ArrayType::get(I64, Table.size());
  llvm::SmallVector<llvm::Constant *, 48> Elems;
  Elems.reserve(Table.size());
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
                                 llvm::Value *R2Ptr, llvm::Value *TgtPtr,
                                 const PfLayout &Layout,
                                 llvm::Value *RetKeyArg) {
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

  // Outer polymorphic exponentiation loop:
  //   step = 0:                     Acc = MontMul(Pad, R2); Base = Acc
  //   step in 1..TotalSteps-1:      bit `step` of MulBaseMask selects Base vs Acc
  B.SetInsertPoint(ExpHeadBB);
  llvm::PHINode *Step = B.CreatePHI(I32, 2, "pf.step");
  Step->addIncoming(B.getInt32(0), PadDoneBB);
  llvm::Value *IsStep0 = B.CreateICmpEQ(Step, B.getInt32(0), "pf.s0");
  llvm::Value *SchedShr =
      B.CreateLShr(B.getInt32(Layout.MulBaseMask), Step, "pf.sched");
  llvm::Value *IsMulBase = B.CreateICmpNE(
      B.CreateAnd(SchedShr, B.getInt32(1), "pf.mb"), B.getInt32(0), "pf.ismb");
  llvm::Value *APtr = B.CreateSelect(IsStep0, Pad, Acc, "pf.aptr");
  llvm::Value *BNon0 = B.CreateSelect(IsMulBase, Base, Acc, "pf.bptr1");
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

  llvm::AllocaInst *MidSlot = nullptr;
  {
    llvm::IRBuilder<> EB(&Fn->getEntryBlock(),
                         Fn->getEntryBlock().getFirstInsertionPt());
    MidSlot = EB.CreateAlloca(I64, nullptr, "pf.mid");
    EB.CreateStore(llvm::ConstantInt::get(I64, 0), MidSlot);
  }
  auto *MidCheckBB = llvm::BasicBlock::Create(C, "pf.mid.chk", Fn);
  auto *MidLoopBB = llvm::BasicBlock::Create(C, "pf.mid.loop", Fn);
  auto *MidStoreBB = llvm::BasicBlock::Create(C, "pf.mid.st", Fn);

  B.SetInsertPoint(BaseCheckBB);
  B.CreateCondBr(IsStep0, BaseCopyBB, MidCheckBB);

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

  // On step == TotalSteps - 2, snapshot 64-bit XOR-mul fold of
  // Acc[0..7] = Mont(Pad^(e - 1) mod N) into MidSlot.
  B.SetInsertPoint(MidCheckBB);
  llvm::Value *IsMidStep = B.CreateICmpEQ(
      Step, B.getInt32(pfMidSnapshotStep(Layout.TotalSteps)), "pf.is.mid");
  B.CreateCondBr(IsMidStep, MidLoopBB, ExpLatchBB);

  B.SetInsertPoint(MidLoopBB);
  llvm::PHINode *MidJ = B.CreatePHI(I32, 2, "pf.mj");
  llvm::PHINode *MidFold = B.CreatePHI(I64, 2, "pf.mfold");
  MidJ->addIncoming(B.getInt32(0), MidCheckBB);
  MidFold->addIncoming(llvm::ConstantInt::get(I64, 0), MidCheckBB);
  llvm::Value *MAcc =
      B.CreateLoad(I64, Idx64Ptr(Acc, MidJ, "pf.ma.p"), "pf.ma");
  llvm::Value *MidNext = B.CreateXor(
      B.CreateMul(MidFold, llvm::ConstantInt::get(I64, Layout.MidMul),
                  "pf.mmul"),
      MAcc, "pf.mfn");
  llvm::Value *MidJNext = B.CreateAdd(MidJ, B.getInt32(1), "pf.mj.n");
  MidJ->addIncoming(MidJNext, MidLoopBB);
  MidFold->addIncoming(MidNext, MidLoopBB);
  B.CreateCondBr(B.CreateICmpEQ(MidJNext, B.getInt32(kPfLimbs), "pf.mdone"),
                 MidStoreBB, MidLoopBB);

  B.SetInsertPoint(MidStoreBB);
  B.CreateStore(MidNext, MidSlot);
  B.CreateBr(ExpLatchBB);

  B.SetInsertPoint(ExpLatchBB);
  llvm::Value *StepNext = B.CreateAdd(Step, B.getInt32(1), "pf.step.n");
  Step->addIncoming(StepNext, ExpLatchBB);
  B.CreateCondBr(
      B.CreateICmpEQ(StepNext, B.getInt32(Layout.TotalSteps), "pf.exp.done"),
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
  llvm::Value *Eq =
      B.CreateICmpEQ(QNextDiff, llvm::ConstantInt::get(I64, 0), "pf.eq");
  llvm::Value *MaskSel = B.CreateSelect(
      Eq, llvm::ConstantInt::get(I64, Layout.MatchToken),
      llvm::ConstantInt::get(I64, Layout.MissToken), "pf.tm");
  llvm::Value *KeyedTok = B.CreateXor(RetKeyArg, MaskSel, "pf.tok.raw");
  llvm::Value *MidVal = B.CreateLoad(I64, MidSlot, "pf.mid.v");
  llvm::Value *KeyedMid = B.CreateXor(
      MidVal,
      B.CreateXor(RetKeyArg, llvm::ConstantInt::get(I64, Layout.MidMask),
                  "pf.mid.mk"),
      "pf.mid.raw");
  llvm::Value *ScrubbedPair =
      emitPfPairRetScrubber(B, *Fn->getParent(), KeyedTok, KeyedMid);
  B.CreateRet(ScrubbedPair);
}

inline llvm::Function *getOrCreatePointFunctionHelper(llvm::Module &M,
                                                      uint64_t Seed,
                                                      bool &CreatedNew) {
  if (llvm::Function *Existing = M.getFunction(kPfHelperName)) {
    CreatedNew = false;
    return Existing;
  }
  const PfLayout Layout = pfDeriveLayout(Seed, UINT64_C(0x50465343414c3031));
  llvm::LLVMContext &C = M.getContext();
  llvm::IntegerType *I32 = llvm::Type::getInt32Ty(C);
  llvm::IntegerType *I64 = llvm::Type::getInt64Ty(C);
  llvm::PointerType *PtrTy = llvm::PointerType::get(C, 0);
  llvm::StructType *PairTy = llvm::StructType::get(C, {I64, I64});
  llvm::FunctionType *FnTy =
      llvm::FunctionType::get(PairTy, {I64, PtrTy, I64}, false);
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
  llvm::Argument *RetKeyArg = Fn->getArg(2);
  L0Arg->setName("l0");
  ParamsArg->setName("params");
  RetKeyArg->setName("ret_key");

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

  llvm::Value *NPtr = Idx64Ptr(ParamsArg, B.getInt32(Layout.OffN), "pf.n.p");
  llvm::Value *Ninv =
      B.CreateLoad(I64, Idx64Ptr(ParamsArg, B.getInt32(Layout.OffNinv), "pf.ninv.p"),
                   "pf.ninv");
  llvm::Value *R2Ptr = Idx64Ptr(ParamsArg, B.getInt32(Layout.OffR2), "pf.r2.p");
  llvm::Value *PadKPtr = Idx64Ptr(ParamsArg, B.getInt32(Layout.OffPadK), "pf.padk.p");
  llvm::Value *TgtPtr = Idx64Ptr(ParamsArg, B.getInt32(Layout.OffTarget), "pf.tgt.p");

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
                       Ninv, R2Ptr, TgtPtr, Layout, RetKeyArg);
  pfAttachLayout(Fn, Layout);

  if (llvm::verifyFunction(*Fn, &llvm::errs())) {
    Fn->eraseFromParent();
    CreatedNew = false;
    return nullptr;
  }
  CreatedNew = true;
  return Fn;
}

// Scalar 64-bit RSA-512 midpoint wrapper:
//   i64 @__lyra_pf_mid64(i64 %l0, ptr noalias nonnull readonly %params)
// Returns only the intermediate 512-bit Montgomery exponentiation digest
// R_mid = Mont(Pad^m mod N) so pre-VM IR (such as VM constant-hiding OTPs) can
// bind gated constants to the RSA-512 midpoint without aggregate returns or
// fast-hash preimage oracles.
inline llvm::Function *getOrCreatePointFunctionMidHelper(
    llvm::Module &M, uint64_t Seed, bool &CreatedNew, bool &CreatedPfHelper) {
  CreatedPfHelper = false;
  if (llvm::Function *Existing = M.getFunction(kPfMidHelperName)) {
    CreatedNew = false;
    return Existing;
  }
  llvm::Function *PfFn =
      getOrCreatePointFunctionHelper(M, Seed, CreatedPfHelper);
  if (!PfFn) {
    CreatedNew = false;
    return nullptr;
  }
  llvm::LLVMContext &C = M.getContext();
  llvm::IntegerType *I64 = llvm::Type::getInt64Ty(C);
  llvm::PointerType *PtrTy = llvm::PointerType::get(C, 0);
  llvm::FunctionType *FnTy =
      llvm::FunctionType::get(I64, {I64, PtrTy}, false);
  llvm::Function *Fn = llvm::Function::Create(
      FnTy, llvm::GlobalValue::InternalLinkage, kPfMidHelperName, &M);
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

  const PfLayout Layout = pfReadLayout(PfFn);
  auto *EntryBB = llvm::BasicBlock::Create(C, "pf.mid.entry", Fn);
  llvm::IRBuilder<> B(EntryBB);
  uint64_t RkSalt =
      PfCsprng::derive("lyra.pf.mid64", Seed, 0, 0).nextU64();
  llvm::Value *Rk =
      B.CreateXor(L0Arg, llvm::ConstantInt::get(I64, RkSalt), "pf.mid.rk");
  llvm::CallInst *Call =
      B.CreateCall(PfFn, {L0Arg, ParamsArg, Rk}, "pf.mid.pair");
  Call->setCallingConv(PfFn->getCallingConv());
  llvm::Value *KeyedMid = B.CreateExtractValue(Call, {1}, "pf.mid.kval");
  llvm::Value *Unmask = B.CreateXor(
      Rk, llvm::ConstantInt::get(I64, Layout.MidMask), "pf.mid.unmk");
  llvm::Value *Mid = B.CreateXor(KeyedMid, Unmask, "pf.mid.val");
  B.CreateRet(Mid);

  if (llvm::verifyFunction(*Fn, &llvm::errs())) {
    Fn->eraseFromParent();
    if (CreatedPfHelper && PfFn->use_empty()) {
      PfFn->eraseFromParent();
      CreatedPfHelper = false;
    }
    CreatedNew = false;
    return nullptr;
  }
  CreatedNew = true;
  return Fn;
}

// Per-use nonlinear domain-separation mixer over a 64-bit RSA-512 midpoint
// key so no two constants under the same gate share a pad or cancel under XOR.
inline uint64_t pfDomainMix64(uint64_t Key, uint64_t Salt, uint64_t OddMul) {
  uint64_t M = OddMul | UINT64_C(1);
  uint64_t T = (Key ^ Salt) * M;
  return T ^ (T >> 31) ^ (T >> 17);
}

inline llvm::Value *emitPfDomainMix64(llvm::IRBuilder<> &B, llvm::Value *Key,
                                      uint64_t Salt, uint64_t OddMul) {
  llvm::Type *I64 = llvm::Type::getInt64Ty(B.getContext());
  uint64_t M = OddMul | UINT64_C(1);
  llvm::Value *X =
      B.CreateXor(Key, llvm::ConstantInt::get(I64, Salt), "pf.dm.x");
  llvm::Value *T =
      B.CreateMul(X, llvm::ConstantInt::get(I64, M), "pf.dm.m");
  llvm::Value *S1 =
      B.CreateLShr(T, llvm::ConstantInt::get(I64, 31), "pf.dm.s1");
  llvm::Value *S2 =
      B.CreateLShr(T, llvm::ConstantInt::get(I64, 17), "pf.dm.s2");
  return B.CreateXor(B.CreateXor(T, S1, "pf.dm.x1"), S2, "pf.dm.out");
}

// Exact byte-slice RSA-512 point-function helper:
//   i1 @__lyra_pf_memeq(ptr readonly nonnull %buf, i64 %len, ptr readonly noalias nonnull %params)
// Loads exactly %len bytes (`1 <= len <= 56`, alignment 1) into Pad[0..6] XOR
// PadK[0..6] with Pad[7] clamped into [2^62, 2^63), then checks
// MontExp(Pad, 65537, N) == Target with zero external libcalls.
inline llvm::Function *getOrCreatePointFunctionMemEqHelper(llvm::Module &M,
                                                           uint64_t Seed,
                                                           bool &CreatedNew) {
  if (llvm::Function *Existing = M.getFunction(kPfMemEqHelperName)) {
    CreatedNew = false;
    return Existing;
  }
  const PfLayout Layout = pfDeriveLayout(Seed, UINT64_C(0x50464d454d455132));
  llvm::LLVMContext &C = M.getContext();
  llvm::IntegerType *I8 = llvm::Type::getInt8Ty(C);
  llvm::IntegerType *I32 = llvm::Type::getInt32Ty(C);
  llvm::IntegerType *I64 = llvm::Type::getInt64Ty(C);
  llvm::PointerType *PtrTy = llvm::PointerType::get(C, 0);
  llvm::StructType *PairTy = llvm::StructType::get(C, {I64, I64});
  llvm::FunctionType *FnTy =
      llvm::FunctionType::get(PairTy, {PtrTy, I64, PtrTy, I64}, false);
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
  llvm::Argument *RetKeyArg = Fn->getArg(3);
  BufArg->setName("buf");
  LenArg->setName("len");
  ParamsArg->setName("params");
  RetKeyArg->setName("ret_key");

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

  llvm::Value *NPtr = Idx64Ptr(ParamsArg, B.getInt32(Layout.OffN), "pf.n.p");
  llvm::Value *Ninv =
      B.CreateLoad(I64, Idx64Ptr(ParamsArg, B.getInt32(Layout.OffNinv), "pf.ninv.p"),
                   "pf.ninv");
  llvm::Value *R2Ptr = Idx64Ptr(ParamsArg, B.getInt32(Layout.OffR2), "pf.r2.p");
  llvm::Value *PadKPtr = Idx64Ptr(ParamsArg, B.getInt32(Layout.OffPadK), "pf.padk.p");
  llvm::Value *TgtPtr = Idx64Ptr(ParamsArg, B.getInt32(Layout.OffTarget), "pf.tgt.p");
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
                       Ninv, R2Ptr, TgtPtr, Layout, RetKeyArg);
  pfAttachLayout(Fn, Layout);

  if (llvm::verifyFunction(*Fn, &llvm::errs())) {
    Fn->eraseFromParent();
    CreatedNew = false;
    return nullptr;
  }
  CreatedNew = true;
  return Fn;
}

inline std::array<uint64_t, 4> pfMul2x2To4(const std::array<uint64_t, 2> &A,
                                           const std::array<uint64_t, 2> &B) {
  std::array<uint64_t, 4> Out{};
  for (unsigned I = 0; I != 2; ++I) {
    uint64_t Carry = 0;
    for (unsigned J = 0; J != 2; ++J) {
      uint64_t Hi = 0;
      uint64_t Lo = 0;
      pfMac64(Out[I + J], A[I], B[J], Carry, Hi, Lo);
      Out[I + J] = Lo;
      Carry = Hi;
    }
    Out[I + 2] += Carry;
  }
  return Out;
}

inline std::array<uint64_t, 4> pfMod8By4(const std::array<uint64_t, 8> &A,
                                         const std::array<uint64_t, 4> &M) {
  std::array<uint64_t, 4> Rem{};
  for (int Bit = 511; Bit >= 0; --Bit) {
    uint64_t Carry = (A[Bit / 64] >> (Bit % 64)) & UINT64_C(1);
    for (unsigned J = 0; J != 4; ++J) {
      uint64_t NextCarry = Rem[J] >> 63;
      Rem[J] = (Rem[J] << 1) | Carry;
      Carry = NextCarry;
    }
    if (Carry || pfGeq<4>(Rem, M))
      pfSub<4>(Rem, Rem, M);
  }
  return Rem;
}

template <unsigned ExpLimbs>
inline std::array<uint64_t, 4>
pfMontExp4(const std::array<uint64_t, 4> &BaseM,
           const std::array<uint64_t, ExpLimbs> &Exp,
           const std::array<uint64_t, 4> &Mod, uint64_t Ninv,
           const std::array<uint64_t, 4> &OneM) {
  int HighBit = static_cast<int>(ExpLimbs * 64) - 1;
  while (HighBit >= 0 &&
         ((Exp[HighBit / 64] >> (HighBit % 64)) & UINT64_C(1)) == 0)
    --HighBit;
  auto Acc = OneM;
  for (int Bit = HighBit; Bit >= 0; --Bit) {
    Acc = pfMontMul<4>(Acc, Acc, Mod, Ninv);
    if ((Exp[Bit / 64] >> (Bit % 64)) & UINT64_C(1))
      Acc = pfMontMul<4>(Acc, BaseM, Mod, Ninv);
  }
  return Acc;
}

inline bool pfIsProbablePrime128(const std::array<uint64_t, 2> &R,
                                 PfCsprng &Rng) {
  if ((R[0] & UINT64_C(1)) == 0 || R[1] < (UINT64_C(7) << 61))
    return false;
  static constexpr uint16_t kSmallPrimes[] = {
      3,   5,   7,   11,  13,  17,  19,  23,  29,  31,  37,  41,  43,  47,
      53,  59,  61,  67,  71,  73,  79,  83,  89,  97,  101, 103, 107, 109,
      113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191,
      193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269,
      271, 277, 281, 283, 293, 307, 311, 313, 317, 331, 337, 347, 349, 353,
      359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421, 431, 433, 439,
      443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523,
  };
  for (uint16_t Pr : kSmallPrimes) {
    if (pfModSmall<2>(R, Pr) == 0)
      return false;
  }
  std::array<uint64_t, 2> RMinus1 = R;
  RMinus1[0] -= 1;
  unsigned S = 0;
  while (S < 128 && ((RMinus1[S / 64] >> (S % 64)) & UINT64_C(1)) == 0)
    ++S;
  std::array<uint64_t, 2> D{};
  unsigned WordShift = S / 64;
  unsigned BitShift = S % 64;
  for (unsigned I = 0; I != 2; ++I) {
    if (I + WordShift < 2) {
      uint64_t Lo = RMinus1[I + WordShift] >> BitShift;
      uint64_t Hi = (BitShift != 0 && I + WordShift + 1 < 2)
                        ? (RMinus1[I + WordShift + 1] << (64 - BitShift))
                        : UINT64_C(0);
      D[I] = Lo | Hi;
    }
  }
  int HighBit = 127;
  while (HighBit > 0 &&
         ((D[HighBit / 64] >> (HighBit % 64)) & UINT64_C(1)) == 0)
    --HighBit;
  uint64_t Ninv = pfMontInv(R[0]);
  auto R2 = pfComputeR2<2>(R);
  std::array<uint64_t, 2> One{1, 0};
  auto OneM = pfMontMul<2>(One, R2, R, Ninv);
  auto NegOneM = pfMontMul<2>(RMinus1, R2, R, Ninv);
  static constexpr uint64_t kFixedBases[12] = {2,  3,  5,  7,  11, 13,
                                               17, 19, 23, 29, 31, 37};
  for (unsigned Round = 0; Round != 24; ++Round) {
    uint64_t Base = Round < 12 ? kFixedBases[Round]
                               : (Rng.nextU64() | UINT64_C(2));
    std::array<uint64_t, 2> BaseArr{Base, 0};
    auto BaseM = pfMontMul<2>(BaseArr, R2, R, Ninv);
    auto X = OneM;
    for (int Bit = HighBit; Bit >= 0; --Bit) {
      X = pfMontMul<2>(X, X, R, Ninv);
      if ((D[Bit / 64] >> (Bit % 64)) & UINT64_C(1))
        X = pfMontMul<2>(X, BaseM, R, Ninv);
    }
    if (X == OneM || X == NegOneM)
      continue;
    bool Passed = false;
    for (unsigned J = 1; J < S; ++J) {
      X = pfMontMul<2>(X, X, R, Ninv);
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

inline std::array<uint64_t, 2> pfGeneratePrime128(PfCsprng &Rng) {
  auto Draw = [&]() {
    std::array<uint64_t, 2> R{Rng.nextU64(), Rng.nextU64()};
    R[1] = (R[1] & UINT64_C(0x1fffffffffffffff)) | UINT64_C(0xe000000000000000);
    R[0] |= UINT64_C(1);
    return R;
  };
  auto R = Draw();
  while (!pfIsProbablePrime128(R, Rng)) {
    uint64_t S0 = R[0] + UINT64_C(2);
    uint64_t Carry = S0 < R[0] ? UINT64_C(1) : UINT64_C(0);
    R[0] = S0;
    R[1] += Carry;
    if (R[1] < UINT64_C(0xe000000000000000))
      R = Draw();
  }
  return R;
}

// Generates a 256-bit prime P = 2 * K * R + 1 where R is a 128-bit prime
// in [7/8 * 2^128, 2^128) and K in [7/16 * 2^128, 1/2 * 2^128), guaranteeing
// 3 * 2^254 < P < 2^256 so N = P * Q >= 2^511 and R | (P - 1).
inline std::array<uint64_t, 4>
pfGenerateSpecialPrime256(const std::array<uint64_t, 2> &R, PfCsprng &Rng,
                          std::array<uint64_t, 2> &OutTwoK) {
  auto DrawK = [&]() {
    std::array<uint64_t, 2> K{Rng.nextU64(), Rng.nextU64()};
    K[1] = (K[1] & UINT64_C(0x0fffffffffffffff)) | UINT64_C(0x7000000000000000);
    return K;
  };
  auto K = DrawK();
  for (;;) {
    std::array<uint64_t, 2> TwoK{K[0] << 1, (K[1] << 1) | (K[0] >> 63)};
    auto P = pfMul2x2To4(TwoK, R);
    // TwoK is even so P[0] is even; adding 1 cannot carry.
    P[0] |= UINT64_C(1);
    if (P[3] >= (UINT64_C(3) << 62) && pfIsProbablePrime256(P, Rng)) {
      OutTwoK = TwoK;
      return P;
    }
    uint64_t S0 = K[0] + UINT64_C(1);
    uint64_t Carry = S0 < K[0] ? UINT64_C(1) : UINT64_C(0);
    K[0] = S0;
    K[1] += Carry;
    if (K[1] >= UINT64_C(0x8000000000000000))
      K = DrawK();
  }
}

// Builds 512-bit homomorphic 2-share one-way dynamic equality parameters:
//   N = P * Q (P = 2*K*R + 1 with 128-bit prime R > 2^127),
//   g in Z_N^* with g^(2*K) != 1 (mod P) => R | ord_N(g) => ord_N(g) > 2^127.
// Hence x -> g^x mod N is strictly injective on all of [0, 2^64) with
// mathematically zero false positives and zero false negatives.
// Immediately discards P, Q, R, K; emits only (N, Ninv, OneM, G1M, G2M, GInv64M).
struct PfDynEqLayout {
  uint32_t TableWords = 42u;
  uint32_t OffN = 0u;
  uint32_t OffNinv = 8u;
  uint32_t OffOneM = 9u;
  uint32_t OffG1M = 17u;
  uint32_t OffG2M = 25u;
  uint32_t OffGInv64M = 33u;
};

inline PfDynEqLayout pfDeriveDynEqLayout(uint64_t Seed) {
  PfCsprng Rng = PfCsprng::derive("lyra.pfd.lay.v1", Seed, 0, 0);
  uint32_t PadWords = 1u + static_cast<uint32_t>(Rng.nextU64() % 7u);
  uint32_t BlockOrder[6] = {0u, 1u, 2u, 3u, 4u, 5u};
  for (unsigned I = 6; I > 1; --I) {
    unsigned SwapIdx = static_cast<unsigned>(Rng.nextU64() % I);
    std::swap(BlockOrder[I - 1], BlockOrder[SwapIdx]);
  }
  static constexpr uint32_t kLens[6] = {kPfLimbs, 1u, kPfLimbs, kPfLimbs, kPfLimbs, kPfLimbs};
  uint32_t Offs[6] = {};
  uint32_t Cursor = 0u;
  for (unsigned Attempt = 0; Attempt != 16u; ++Attempt) {
    uint32_t Gaps[7] = {};
    for (uint32_t P = 0; P != PadWords; ++P)
      ++Gaps[Rng.nextU64() % 7u];
    Cursor = Gaps[0];
    bool HitNine = false;
    for (unsigned I = 0; I != 6; ++I) {
      unsigned Bid = BlockOrder[I];
      Offs[Bid] = Cursor;
      if (kLens[Bid] == kPfLimbs && (Cursor == 9u || Cursor == 10u))
        HitNine = true;
      Cursor += kLens[Bid] + Gaps[I + 1];
    }
    if (!HitNine)
      break;
    std::swap(BlockOrder[0], BlockOrder[1 + (Attempt % 5u)]);
  }
  return {Cursor, Offs[0], Offs[1], Offs[2], Offs[3], Offs[4], Offs[5]};
}

inline void pfAttachDynEqLayout(llvm::Function *Fn, const PfDynEqLayout &L) {
  llvm::LLVMContext &C = Fn->getContext();
  llvm::IntegerType *I32 = llvm::Type::getInt32Ty(C);
  auto M32 = [&](uint32_t V) -> llvm::Metadata * {
    return llvm::ConstantAsMetadata::get(llvm::ConstantInt::get(I32, V));
  };
  llvm::Metadata *Vals[7] = {
      M32(L.TableWords), M32(L.OffN),   M32(L.OffNinv),
      M32(L.OffOneM),    M32(L.OffG1M), M32(L.OffG2M), M32(L.OffGInv64M),
  };
  Fn->setMetadata("lyra.pfd.cfg", llvm::MDNode::get(C, Vals));
}

inline PfDynEqLayout pfReadDynEqLayout(const llvm::Function *Fn) {
  PfDynEqLayout L;
  if (!Fn)
    return L;
  llvm::MDNode *MD = Fn->getMetadata("lyra.pfd.cfg");
  if (!MD || MD->getNumOperands() != 7)
    return L;
  auto R32 = [&](unsigned Idx) -> uint32_t {
    if (auto *CM = llvm::dyn_cast<llvm::ConstantAsMetadata>(MD->getOperand(Idx)))
      if (auto *CI = llvm::dyn_cast<llvm::ConstantInt>(CM->getValue()))
        return static_cast<uint32_t>(CI->getZExtValue());
    return 0u;
  };
  return {R32(0), R32(1), R32(2), R32(3), R32(4), R32(5), R32(6)};
}

inline bool pfBuildDynEqParams(const llvm::Function *DynEqFn, uint64_t &Seed,
                               llvm::SmallVectorImpl<uint64_t> &OutTable) {
  const PfDynEqLayout L = pfReadDynEqLayout(DynEqFn);
  PfCsprng PrimeRng = PfCsprng::derive("lyra.pf.deq.p.v1", Seed, 0, 0);
  PfCsprng GenRng = PfCsprng::derive("lyra.pf.deq.g.v1", Seed, 0, 0);
  PfCsprng AdvRng = PfCsprng::derive("lyra.pf.deq.a.v1", Seed, 0, 0);
  Seed = AdvRng.nextU64();

  auto R = pfGeneratePrime128(PrimeRng);
  std::array<uint64_t, 2> TwoK{};
  auto P = pfGenerateSpecialPrime256(R, PrimeRng, TwoK);
  auto Q = pfGeneratePrime256(PrimeRng);
  while (Q == P ||
         (P[3] > Q[3] ? (P[3] - Q[3]) : (Q[3] - P[3])) < (UINT64_C(1) << 32)) {
    Q = pfGeneratePrime256(PrimeRng);
  }
  auto N = pfMul4x4To8(P, Q);
  uint64_t Ninv = pfMontInv(N[0]);
  auto R2 = pfComputeR2<kPfLimbs>(N);
  std::array<uint64_t, kPfLimbs> One8{1, 0, 0, 0, 0, 0, 0, 0};
  auto OneM = pfMontMul<kPfLimbs>(One8, R2, N, Ninv);

  uint64_t NinvP = pfMontInv(P[0]);
  auto R2P = pfComputeR2<4>(P);
  std::array<uint64_t, 4> One4{1, 0, 0, 0};
  auto OneMP = pfMontMul<4>(One4, R2P, P, NinvP);

  uint64_t NinvQ = pfMontInv(Q[0]);
  auto R2Q = pfComputeR2<4>(Q);
  auto OneMQ = pfMontMul<4>(One4, R2Q, Q, NinvQ);

  std::array<uint64_t, kPfLimbs> G{};
  std::array<uint64_t, 4> Gp{};
  std::array<uint64_t, 4> Gq{};
  std::array<uint64_t, 4> GpM{};
  std::array<uint64_t, 4> GqM{};
  for (;;) {
    for (unsigned I = 0; I != kPfLimbs; ++I)
      G[I] = GenRng.nextU64();
    // Guarantee 2 <= G < N cleanly.
    G[kPfLimbs - 1] %= N[kPfLimbs - 1];
    G[0] |= UINT64_C(2);
    Gp = pfMod8By4(G, P);
    Gq = pfMod8By4(G, Q);
    std::array<uint64_t, 4> Zero4{};
    if (Gp == Zero4 || Gp == One4 || Gq == Zero4 || Gq == One4)
      continue;
    GpM = pfMontMul<4>(Gp, R2P, P, NinvP);
    GqM = pfMontMul<4>(Gq, R2Q, Q, NinvQ);
    // Verify R | ord_P(Gp) by checking Gp^((P-1)/R) = Gp^(2*K) != 1 (mod P).
    if (pfMontExp4<2>(GpM, TwoK, P, NinvP, OneMP) == OneMP)
      continue;
    // Also reject trivial +/-1 (mod Q).
    if (pfMontMul<4>(GqM, GqM, Q, NinvQ) == OneMQ)
      continue;
    break;
  }

  // Compute SpInv = (Gp^(2^64))^(P - 2) mod P and SqInv = (Gq^(2^64))^(Q - 2) mod Q.
  auto SpM = GpM;
  for (unsigned I = 0; I != 64; ++I)
    SpM = pfMontMul<4>(SpM, SpM, P, NinvP);
  std::array<uint64_t, 4> Two4{2, 0, 0, 0};
  std::array<uint64_t, 4> PMinus2{};
  pfSub<4>(PMinus2, P, Two4);
  auto SpInvM = pfMontExp4<4>(SpM, PMinus2, P, NinvP, OneMP);
  auto SpInv = pfMontMul<4>(SpInvM, One4, P, NinvP);

  auto SqM = GqM;
  for (unsigned I = 0; I != 64; ++I)
    SqM = pfMontMul<4>(SqM, SqM, Q, NinvQ);
  std::array<uint64_t, 4> QMinus2{};
  pfSub<4>(QMinus2, Q, Two4);
  auto SqInvM = pfMontExp4<4>(SqM, QMinus2, Q, NinvQ, OneMQ);
  auto SqInv = pfMontMul<4>(SqInvM, One4, Q, NinvQ);

  // Combine via CRT:
  //   H = ((SpInv - SqInv) mod P) * (Q^(-1) mod P) mod P
  //   GInv64 = SqInv + Q * H  (guaranteed < Q*P = N).
  std::array<uint64_t, 8> QExt{Q[0], Q[1], Q[2], Q[3], 0, 0, 0, 0};
  auto QModP = pfMod8By4(QExt, P);
  auto QModPM = pfMontMul<4>(QModP, R2P, P, NinvP);
  auto QInvMP = pfMontExp4<4>(QModPM, PMinus2, P, NinvP, OneMP);

  std::array<uint64_t, 8> SqExt{SqInv[0], SqInv[1], SqInv[2], SqInv[3],
                                0,        0,        0,        0};
  auto SqModP = pfMod8By4(SqExt, P);
  std::array<uint64_t, 4> DiffP{};
  if (pfGeq<4>(SpInv, SqModP)) {
    pfSub<4>(DiffP, SpInv, SqModP);
  } else {
    std::array<uint64_t, 4> PMs{};
    pfSub<4>(PMs, P, SqModP);
    uint64_t Carry = 0;
    for (unsigned I = 0; I != 4; ++I) {
      uint64_t S1 = PMs[I] + SpInv[I];
      uint64_t C1 = S1 < PMs[I] ? UINT64_C(1) : UINT64_C(0);
      uint64_t S2 = S1 + Carry;
      uint64_t C2 = S2 < S1 ? UINT64_C(1) : UINT64_C(0);
      DiffP[I] = S2;
      Carry = C1 + C2;
    }
  }
  // DiffP is normal, QInvMP is Mont_P(Q^-1), so MontMul(DiffP, QInvMP) = DiffP * Q^-1 mod P.
  auto H = pfMontMul<4>(DiffP, QInvMP, P, NinvP);
  auto GInv64 = pfMul4x4To8(Q, H);
  uint64_t AddCarry = 0;
  for (unsigned I = 0; I != kPfLimbs; ++I) {
    uint64_t AddTerm = I < 4 ? SqInv[I] : UINT64_C(0);
    uint64_t S1 = GInv64[I] + AddTerm;
    uint64_t C1 = S1 < GInv64[I] ? UINT64_C(1) : UINT64_C(0);
    uint64_t S2 = S1 + AddCarry;
    uint64_t C2 = S2 < S1 ? UINT64_C(1) : UINT64_C(0);
    GInv64[I] = S2;
    AddCarry = C1 + C2;
  }

  auto G1M = pfMontMul<kPfLimbs>(G, R2, N, Ninv);
  auto G2M = pfMontMul<kPfLimbs>(G1M, G1M, N, Ninv);
  auto GInv64M = pfMontMul<kPfLimbs>(GInv64, R2, N, Ninv);

  // Compile-time algebraic self-check: g^(2^64) * g^(-2^64) == 1 (mod N).
  auto Step64 = G1M;
  for (unsigned I = 0; I != 64; ++I)
    Step64 = pfMontMul<kPfLimbs>(Step64, Step64, N, Ninv);
  if (pfMontMul<kPfLimbs>(Step64, GInv64M, N, Ninv) != OneM)
    return false;

  OutTable.resize(L.TableWords);
  for (uint32_t W = 0; W != L.TableWords; ++W)
    OutTable[W] = GenRng.nextU64();
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[L.OffN + I] = N[I];
  OutTable[L.OffNinv] = Ninv;
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[L.OffOneM + I] = OneM[I];
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[L.OffG1M + I] = G1M[I];
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[L.OffG2M + I] = G2M[I];
  for (unsigned I = 0; I != kPfLimbs; ++I)
    OutTable[L.OffGInv64M + I] = GInv64M[I];
  return true;
}

inline llvm::GlobalVariable *
pfCreateDynEqParamGlobal(llvm::Module &M, const llvm::Twine &Name,
                         llvm::ArrayRef<uint64_t> Table) {
  llvm::LLVMContext &C = M.getContext();
  llvm::IntegerType *I64 = llvm::Type::getInt64Ty(C);
  llvm::ArrayType *ArrTy = llvm::ArrayType::get(I64, Table.size());
  llvm::SmallVector<llvm::Constant *, 56> Elems;
  Elems.reserve(Table.size());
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

// Homomorphic 2-share 512-bit one-way dynamic equality helper:
//   i1 @__lyra_pf_dyneq(i64 %a, i64 %b, i64 %c, i64 %d, ptr readonly noalias nonnull %params)
// Computes C_L = Mont(g^((a + b) mod 2^64) mod N) and
//          C_R = Mont(g^((c + d) mod 2^64) mod N)
// via constant-time Shamir simultaneous 2-share Montgomery exponentiation
// without ever materializing (a + b) or (c + d), then returns C_L == C_R.
inline llvm::Function *getOrCreatePointFunctionDynEqHelper(llvm::Module &M,
                                                           uint64_t Seed,
                                                           bool &CreatedNew) {
  if (llvm::Function *Existing = M.getFunction(kPfDynEqHelperName)) {
    CreatedNew = false;
    return Existing;
  }
  const PfDynEqLayout Layout = pfDeriveDynEqLayout(Seed);
  llvm::LLVMContext &C = M.getContext();
  llvm::IntegerType *I1 = llvm::Type::getInt1Ty(C);
  llvm::IntegerType *I32 = llvm::Type::getInt32Ty(C);
  llvm::IntegerType *I64 = llvm::Type::getInt64Ty(C);
  llvm::IntegerType *I128 = llvm::Type::getInt128Ty(C);
  llvm::PointerType *PtrTy = llvm::PointerType::get(C, 0);
  llvm::FunctionType *FnTy =
      llvm::FunctionType::get(I1, {I64, I64, I64, I64, PtrTy}, false);
  llvm::Function *Fn = llvm::Function::Create(
      FnTy, llvm::GlobalValue::InternalLinkage, kPfDynEqHelperName, &M);
  Fn->setCallingConv(llvm::CallingConv::C);
  Fn->addFnAttr(llvm::Attribute::NoUnwind);
  Fn->addFnAttr(llvm::Attribute::WillReturn);
  Fn->addFnAttr(llvm::Attribute::NoInline);
  Fn->addFnAttr(llvm::Attribute::getWithMemoryEffects(
      C, llvm::MemoryEffects::argMemOnly(llvm::ModRefInfo::Ref)));
  Fn->addFnAttr("lyra.runtime");
  Fn->addParamAttr(4, llvm::Attribute::ReadOnly);
  Fn->addParamAttr(4, llvm::Attribute::NoAlias);
  Fn->addParamAttr(4, llvm::Attribute::NonNull);

  llvm::Argument *ArgA = Fn->getArg(0);
  llvm::Argument *ArgB = Fn->getArg(1);
  llvm::Argument *ArgC = Fn->getArg(2);
  llvm::Argument *ArgD = Fn->getArg(3);
  llvm::Argument *ParamsArg = Fn->getArg(4);
  ArgA->setName("a");
  ArgB->setName("b");
  ArgC->setName("c");
  ArgD->setName("d");
  ParamsArg->setName("params");

  llvm::ArrayType *Arr8 = llvm::ArrayType::get(I64, kPfLimbs);
  llvm::ArrayType *Arr9 = llvm::ArrayType::get(I64, kPfLimbs + 1);

  auto *EntryBB = llvm::BasicBlock::Create(C, "pfd.entry", Fn);
  auto *SideHeadBB = llvm::BasicBlock::Create(C, "pfd.side", Fn);
  auto *InitAccBB = llvm::BasicBlock::Create(C, "pfd.init", Fn);
  auto *ExpHeadBB = llvm::BasicBlock::Create(C, "pfd.exp.head", Fn);
  auto *ZeroLoopBB = llvm::BasicBlock::Create(C, "pfd.zero.loop", Fn);
  auto *CiosHeadBB = llvm::BasicBlock::Create(C, "pfd.cios.i", Fn);
  auto *MulLoopBB = llvm::BasicBlock::Create(C, "pfd.mul.j", Fn);
  auto *RedPrepBB = llvm::BasicBlock::Create(C, "pfd.red.prep", Fn);
  auto *RedLoopBB = llvm::BasicBlock::Create(C, "pfd.red.j", Fn);
  auto *CiosLatchBB = llvm::BasicBlock::Create(C, "pfd.cios.latch", Fn);
  auto *SubPrepBB = llvm::BasicBlock::Create(C, "pfd.sub.prep", Fn);
  auto *SubLoopBB = llvm::BasicBlock::Create(C, "pfd.sub.j", Fn);
  auto *WbPrepBB = llvm::BasicBlock::Create(C, "pfd.wb.prep", Fn);
  auto *WbLoopBB = llvm::BasicBlock::Create(C, "pfd.wb.j", Fn);
  auto *ExpLatchBB = llvm::BasicBlock::Create(C, "pfd.exp.latch", Fn);
  auto *SideDoneBB = llvm::BasicBlock::Create(C, "pfd.side.done", Fn);
  auto *SaveLBB = llvm::BasicBlock::Create(C, "pfd.savel", Fn);
  auto *CmpPrepBB = llvm::BasicBlock::Create(C, "pfd.cmp.prep", Fn);
  auto *CmpLoopBB = llvm::BasicBlock::Create(C, "pfd.cmp.j", Fn);
  auto *RetBB = llvm::BasicBlock::Create(C, "pfd.ret", Fn);

  llvm::IRBuilder<> B(EntryBB);
  llvm::AllocaInst *Acc = B.CreateAlloca(Arr8, nullptr, "pfd.acc");
  llvm::AllocaInst *SaveL = B.CreateAlloca(Arr8, nullptr, "pfd.savel");
  llvm::AllocaInst *Tmp = B.CreateAlloca(Arr9, nullptr, "pfd.tmp");
  llvm::AllocaInst *Diff = B.CreateAlloca(Arr8, nullptr, "pfd.diff");

  auto Idx64Ptr = [&](llvm::Value *BasePtr, llvm::Value *Idx,
                      const char *Name) {
    return B.CreateInBoundsGEP(I64, BasePtr, Idx, Name);
  };

  llvm::Value *NPtr = Idx64Ptr(ParamsArg, B.getInt32(Layout.OffN), "pfd.n.p");
  llvm::Value *Ninv =
      B.CreateLoad(I64, Idx64Ptr(ParamsArg, B.getInt32(Layout.OffNinv), "pfd.ninv.p"),
                   "pfd.ninv");
  llvm::Value *OneMPtr = Idx64Ptr(ParamsArg, B.getInt32(Layout.OffOneM), "pfd.one.p");
  llvm::Value *G1MPtr = Idx64Ptr(ParamsArg, B.getInt32(Layout.OffG1M), "pfd.g1.p");
  llvm::Value *G2MPtr = Idx64Ptr(ParamsArg, B.getInt32(Layout.OffG2M), "pfd.g2.p");
  llvm::Value *GInv64MPtr = Idx64Ptr(ParamsArg, B.getInt32(Layout.OffGInv64M), "pfd.ginv.p");
  B.CreateBr(SideHeadBB);

  // Outer 2-side loop: Side = 0 -> (A, B), Side = 1 -> (C, D).
  B.SetInsertPoint(SideHeadBB);
  llvm::PHINode *Side = B.CreatePHI(I32, 2, "pfd.side.v");
  Side->addIncoming(B.getInt32(0), EntryBB);
  llvm::Value *IsSide0 = B.CreateICmpEQ(Side, B.getInt32(0), "pfd.is0");
  llvm::Value *CurX = B.CreateSelect(IsSide0, ArgA, ArgC, "pfd.x");
  llvm::Value *CurY = B.CreateSelect(IsSide0, ArgB, ArgD, "pfd.y");
  // Carry bit of (CurX + CurY >= 2^64) without computing (CurX + CurY):
  //   carry = (CurY != 0) && (CurX >=u (0 - CurY)).
  llvm::Value *NegY =
      B.CreateSub(llvm::ConstantInt::get(I64, 0), CurY, "pfd.negy");
  llvm::Value *HasCarry = B.CreateAnd(
      B.CreateICmpNE(CurY, llvm::ConstantInt::get(I64, 0), "pfd.ynz"),
      B.CreateICmpUGE(CurX, NegY, "pfd.cge"), "pfd.carry");
  llvm::Value *CarryPtr =
      B.CreateSelect(HasCarry, GInv64MPtr, OneMPtr, "pfd.cptr");
  B.CreateBr(InitAccBB);

  // Initialize Acc[0..7] = OneM[0..7].
  B.SetInsertPoint(InitAccBB);
  llvm::PHINode *InitI = B.CreatePHI(I32, 2, "pfd.ii");
  InitI->addIncoming(B.getInt32(0), SideHeadBB);
  llvm::Value *OneW =
      B.CreateLoad(I64, Idx64Ptr(OneMPtr, InitI, "pfd.iw.p"), "pfd.iw");
  B.CreateStore(OneW, Idx64Ptr(Acc, InitI, "pfd.ia.p"));
  llvm::Value *InitNext = B.CreateAdd(InitI, B.getInt32(1), "pfd.ii.n");
  InitI->addIncoming(InitNext, InitAccBB);
  B.CreateCondBr(B.CreateICmpEQ(InitNext, B.getInt32(kPfLimbs), "pfd.idone"),
                 ExpHeadBB, InitAccBB);

  // Constant-time Shamir 2-share exponentiation steps 0..128:
  //   Step in {0,2,...,126}: Acc = MontMul(Acc, Acc)
  //   Step in {1,3,...,127}: Bit = 63 - (Step >> 1),
  //                          Cnt = ((X >> Bit) & 1) + ((Y >> Bit) & 1),
  //                          Acc = MontMul(Acc, Cnt==2 ? G2M : Cnt==1 ? G1M : OneM)
  //   Step == 128:           Acc = MontMul(Acc, HasCarry ? GInv64M : OneM)
  B.SetInsertPoint(ExpHeadBB);
  llvm::PHINode *Step = B.CreatePHI(I32, 2, "pfd.step");
  Step->addIncoming(B.getInt32(0), InitAccBB);
  llvm::Value *IsCarryStep = B.CreateICmpEQ(Step, B.getInt32(128), "pfd.isc");
  llvm::Value *IsOdd = B.CreateICmpNE(
      B.CreateAnd(Step, B.getInt32(1), "pfd.s1"), B.getInt32(0), "pfd.isodd");
  llvm::Value *BitIdx = B.CreateZExt(
      B.CreateSub(B.getInt32(63),
                  B.CreateLShr(Step, B.getInt32(1), "pfd.sh"), "pfd.bit32"),
      I64, "pfd.bit");
  llvm::Value *BitX = B.CreateAnd(
      B.CreateLShr(CurX, BitIdx, "pfd.xs"), llvm::ConstantInt::get(I64, 1),
      "pfd.bx");
  llvm::Value *BitY = B.CreateAnd(
      B.CreateLShr(CurY, BitIdx, "pfd.ys"), llvm::ConstantInt::get(I64, 1),
      "pfd.by");
  llvm::Value *Cnt = B.CreateAdd(BitX, BitY, "pfd.cnt");
  llvm::Value *OddB1 = B.CreateSelect(
      B.CreateICmpEQ(Cnt, llvm::ConstantInt::get(I64, 1), "pfd.c1"), G1MPtr,
      OneMPtr, "pfd.ob1");
  llvm::Value *OddB = B.CreateSelect(
      B.CreateICmpEQ(Cnt, llvm::ConstantInt::get(I64, 2), "pfd.c2"), G2MPtr,
      OddB1, "pfd.ob");
  llvm::Value *NonCarryB = B.CreateSelect(IsOdd, OddB, Acc, "pfd.ncb");
  llvm::Value *BPtr = B.CreateSelect(IsCarryStep, CarryPtr, NonCarryB, "pfd.bp");
  llvm::Value *APtr = Acc;
  B.CreateBr(ZeroLoopBB);

  // Zero Tmp[0..8].
  B.SetInsertPoint(ZeroLoopBB);
  llvm::PHINode *ZeroI = B.CreatePHI(I32, 2, "pfd.zi");
  ZeroI->addIncoming(B.getInt32(0), ExpHeadBB);
  B.CreateStore(llvm::ConstantInt::get(I64, 0),
                Idx64Ptr(Tmp, ZeroI, "pfd.zt"));
  llvm::Value *ZeroNext = B.CreateAdd(ZeroI, B.getInt32(1), "pfd.zi.n");
  ZeroI->addIncoming(ZeroNext, ZeroLoopBB);
  B.CreateCondBr(B.CreateICmpEQ(ZeroNext, B.getInt32(kPfLimbs + 1), "pfd.zd"),
                 CiosHeadBB, ZeroLoopBB);

  // CIOS outer loop: i = 0..7.
  B.SetInsertPoint(CiosHeadBB);
  llvm::PHINode *CiosI = B.CreatePHI(I32, 2, "pfd.ci");
  CiosI->addIncoming(B.getInt32(0), ZeroLoopBB);
  llvm::Value *Ai64 =
      B.CreateLoad(I64, Idx64Ptr(APtr, CiosI, "pfd.ai.p"), "pfd.ai");
  llvm::Value *Ai128 = B.CreateZExt(Ai64, I128, "pfd.ai128");
  B.CreateBr(MulLoopBB);

  // Inner multiply-add loop: j = 0..7.
  B.SetInsertPoint(MulLoopBB);
  llvm::PHINode *MulJ = B.CreatePHI(I32, 2, "pfd.mj");
  llvm::PHINode *MulC = B.CreatePHI(I64, 2, "pfd.mc");
  MulJ->addIncoming(B.getInt32(0), CiosHeadBB);
  MulC->addIncoming(llvm::ConstantInt::get(I64, 0), CiosHeadBB);
  llvm::Value *TjP = Idx64Ptr(Tmp, MulJ, "pfd.tj.p");
  llvm::Value *Tj = B.CreateLoad(I64, TjP, "pfd.tj");
  llvm::Value *Bj =
      B.CreateLoad(I64, Idx64Ptr(BPtr, MulJ, "pfd.bj.p"), "pfd.bj");
  llvm::Value *Prod =
      B.CreateMul(Ai128, B.CreateZExt(Bj, I128, "pfd.bj128"), "pfd.prod");
  llvm::Value *MSum1 =
      B.CreateAdd(Prod, B.CreateZExt(Tj, I128, "pfd.tj128"), "pfd.ms1");
  llvm::Value *MSum =
      B.CreateAdd(MSum1, B.CreateZExt(MulC, I128, "pfd.mc128"), "pfd.ms");
  B.CreateStore(B.CreateTrunc(MSum, I64, "pfd.mlo"), TjP);
  llvm::Value *MulCNext = B.CreateTrunc(
      B.CreateLShr(MSum, llvm::ConstantInt::get(I128, 64), "pfd.mhi128"), I64,
      "pfd.mhi");
  llvm::Value *MulJNext = B.CreateAdd(MulJ, B.getInt32(1), "pfd.mj.n");
  MulJ->addIncoming(MulJNext, MulLoopBB);
  MulC->addIncoming(MulCNext, MulLoopBB);
  B.CreateCondBr(B.CreateICmpEQ(MulJNext, B.getInt32(kPfLimbs), "pfd.md"),
                 RedPrepBB, MulLoopBB);

  // Add carry into Tmp[8] and prepare Montgomery reduction step.
  B.SetInsertPoint(RedPrepBB);
  llvm::Value *T8P = Idx64Ptr(Tmp, B.getInt32(kPfLimbs), "pfd.t8.p");
  llvm::Value *T8Old = B.CreateLoad(I64, T8P, "pfd.t8.o");
  llvm::Value *T8Sum = B.CreateAdd(B.CreateZExt(T8Old, I128, "pfd.t8.128"),
                                   B.CreateZExt(MulCNext, I128, "pfd.mc.128"),
                                   "pfd.t8.s");
  llvm::Value *T8Mid = B.CreateTrunc(T8Sum, I64, "pfd.t8.m");
  llvm::Value *Extra = B.CreateTrunc(
      B.CreateLShr(T8Sum, llvm::ConstantInt::get(I128, 64), "pfd.ex128"), I64,
      "pfd.extra");
  B.CreateStore(T8Mid, T8P);

  llvm::Value *T0 = B.CreateLoad(I64, Idx64Ptr(Tmp, B.getInt32(0), "pfd.t0.p"),
                                 "pfd.t0");
  llvm::Value *MVal = B.CreateMul(T0, Ninv, "pfd.m");
  llvm::Value *M128 = B.CreateZExt(MVal, I128, "pfd.m128");
  llvm::Value *N0 = B.CreateLoad(I64, Idx64Ptr(NPtr, B.getInt32(0), "pfd.n0.p"),
                                 "pfd.n0");
  llvm::Value *R0 = B.CreateAdd(
      B.CreateZExt(T0, I128, "pfd.t0.128"),
      B.CreateMul(M128, B.CreateZExt(N0, I128, "pfd.n0.128"), "pfd.mn0"),
      "pfd.r0");
  llvm::Value *RCarry0 = B.CreateTrunc(
      B.CreateLShr(R0, llvm::ConstantInt::get(I128, 64), "pfd.rc0.128"), I64,
      "pfd.rc0");
  B.CreateBr(RedLoopBB);

  // Inner reduction loop: j = 1..7.
  B.SetInsertPoint(RedLoopBB);
  llvm::PHINode *RedJ = B.CreatePHI(I32, 2, "pfd.rj");
  llvm::PHINode *RedC = B.CreatePHI(I64, 2, "pfd.rc");
  RedJ->addIncoming(B.getInt32(1), RedPrepBB);
  RedC->addIncoming(RCarry0, RedPrepBB);
  llvm::Value *RTj =
      B.CreateLoad(I64, Idx64Ptr(Tmp, RedJ, "pfd.rtj.p"), "pfd.rtj");
  llvm::Value *RNj =
      B.CreateLoad(I64, Idx64Ptr(NPtr, RedJ, "pfd.rnj.p"), "pfd.rnj");
  llvm::Value *RProd =
      B.CreateMul(M128, B.CreateZExt(RNj, I128, "pfd.rnj128"), "pfd.rprod");
  llvm::Value *RSum1 =
      B.CreateAdd(RProd, B.CreateZExt(RTj, I128, "pfd.rtj128"), "pfd.rs1");
  llvm::Value *RSum =
      B.CreateAdd(RSum1, B.CreateZExt(RedC, I128, "pfd.rc128"), "pfd.rs");
  llvm::Value *RedJm1 = B.CreateSub(RedJ, B.getInt32(1), "pfd.rjm1");
  B.CreateStore(B.CreateTrunc(RSum, I64, "pfd.rlo"),
                Idx64Ptr(Tmp, RedJm1, "pfd.rtm1.p"));
  llvm::Value *RedCNext = B.CreateTrunc(
      B.CreateLShr(RSum, llvm::ConstantInt::get(I128, 64), "pfd.rhi128"), I64,
      "pfd.rhi");
  llvm::Value *RedJNext = B.CreateAdd(RedJ, B.getInt32(1), "pfd.rj.n");
  RedJ->addIncoming(RedJNext, RedLoopBB);
  RedC->addIncoming(RedCNext, RedLoopBB);
  B.CreateCondBr(B.CreateICmpEQ(RedJNext, B.getInt32(kPfLimbs), "pfd.rd"),
                 CiosLatchBB, RedLoopBB);

  // Store Tmp[7] and Tmp[8], advance CIOS i.
  B.SetInsertPoint(CiosLatchBB);
  llvm::Value *R8Sum = B.CreateAdd(B.CreateZExt(T8Mid, I128, "pfd.r8t.128"),
                                   B.CreateZExt(RedCNext, I128, "pfd.r8c.128"),
                                   "pfd.r8s");
  B.CreateStore(B.CreateTrunc(R8Sum, I64, "pfd.t7.new"),
                Idx64Ptr(Tmp, B.getInt32(kPfLimbs - 1), "pfd.t7.p"));
  llvm::Value *RExtra = B.CreateTrunc(
      B.CreateLShr(R8Sum, llvm::ConstantInt::get(I128, 64), "pfd.rex128"), I64,
      "pfd.rex");
  B.CreateStore(B.CreateAdd(Extra, RExtra, "pfd.t8.new"), T8P);
  llvm::Value *CiosNext = B.CreateAdd(CiosI, B.getInt32(1), "pfd.ci.n");
  CiosI->addIncoming(CiosNext, CiosLatchBB);
  B.CreateCondBr(B.CreateICmpEQ(CiosNext, B.getInt32(kPfLimbs), "pfd.cd"),
                 SubPrepBB, CiosHeadBB);

  // Conditional subtraction Diff = Tmp[0..7] - N[0..7].
  B.SetInsertPoint(SubPrepBB);
  B.CreateBr(SubLoopBB);

  B.SetInsertPoint(SubLoopBB);
  llvm::PHINode *SubJ = B.CreatePHI(I32, 2, "pfd.sj");
  llvm::PHINode *SubBw = B.CreatePHI(I64, 2, "pfd.sbw");
  SubJ->addIncoming(B.getInt32(0), SubPrepBB);
  SubBw->addIncoming(llvm::ConstantInt::get(I64, 0), SubPrepBB);
  llvm::Value *STj =
      B.CreateLoad(I64, Idx64Ptr(Tmp, SubJ, "pfd.stj.p"), "pfd.stj");
  llvm::Value *SNj =
      B.CreateLoad(I64, Idx64Ptr(NPtr, SubJ, "pfd.snj.p"), "pfd.snj");
  llvm::Value *Sub1 = B.CreateSub(B.CreateZExt(STj, I128, "pfd.st128"),
                                  B.CreateZExt(SNj, I128, "pfd.sn128"),
                                  "pfd.s1");
  llvm::Value *Sub2 =
      B.CreateSub(Sub1, B.CreateZExt(SubBw, I128, "pfd.sb128"), "pfd.s2");
  B.CreateStore(B.CreateTrunc(Sub2, I64, "pfd.dj"),
                Idx64Ptr(Diff, SubJ, "pfd.dj.p"));
  llvm::Value *SubBwNext = B.CreateTrunc(
      B.CreateLShr(Sub2, llvm::ConstantInt::get(I128, 127), "pfd.sb127"), I64,
      "pfd.sbn");
  llvm::Value *SubJNext = B.CreateAdd(SubJ, B.getInt32(1), "pfd.sj.n");
  SubJ->addIncoming(SubJNext, SubLoopBB);
  SubBw->addIncoming(SubBwNext, SubLoopBB);
  B.CreateCondBr(B.CreateICmpEQ(SubJNext, B.getInt32(kPfLimbs), "pfd.sd"),
                 WbPrepBB, SubLoopBB);

  B.SetInsertPoint(WbPrepBB);
  llvm::Value *T8Fin = B.CreateLoad(I64, T8P, "pfd.t8.fin");
  llvm::Value *TakeDiff = B.CreateICmpUGE(T8Fin, SubBwNext, "pfd.takediff");
  B.CreateBr(WbLoopBB);

  // Branchless canonical writeback into Acc[0..7].
  B.SetInsertPoint(WbLoopBB);
  llvm::PHINode *WbJ = B.CreatePHI(I32, 2, "pfd.wj");
  WbJ->addIncoming(B.getInt32(0), WbPrepBB);
  llvm::Value *WDj =
      B.CreateLoad(I64, Idx64Ptr(Diff, WbJ, "pfd.wdj.p"), "pfd.wdj");
  llvm::Value *WTj =
      B.CreateLoad(I64, Idx64Ptr(Tmp, WbJ, "pfd.wtj.p"), "pfd.wtj");
  llvm::Value *WVal = B.CreateSelect(TakeDiff, WDj, WTj, "pfd.wval");
  B.CreateStore(WVal, Idx64Ptr(Acc, WbJ, "pfd.wacc.p"));
  llvm::Value *WbJNext = B.CreateAdd(WbJ, B.getInt32(1), "pfd.wj.n");
  WbJ->addIncoming(WbJNext, WbLoopBB);
  B.CreateCondBr(B.CreateICmpEQ(WbJNext, B.getInt32(kPfLimbs), "pfd.wd"),
                 ExpLatchBB, WbLoopBB);

  B.SetInsertPoint(ExpLatchBB);
  llvm::Value *StepNext = B.CreateAdd(Step, B.getInt32(1), "pfd.step.n");
  Step->addIncoming(StepNext, ExpLatchBB);
  B.CreateCondBr(B.CreateICmpEQ(StepNext, B.getInt32(129), "pfd.exp.done"),
                 SideDoneBB, ExpHeadBB);

  B.SetInsertPoint(SideDoneBB);
  B.CreateCondBr(IsSide0, SaveLBB, CmpPrepBB);

  // After Side == 0, snapshot Acc[0..7] -> SaveL[0..7] and run Side == 1.
  B.SetInsertPoint(SaveLBB);
  llvm::PHINode *SvJ = B.CreatePHI(I32, 2, "pfd.svj");
  SvJ->addIncoming(B.getInt32(0), SideDoneBB);
  llvm::Value *SvVal =
      B.CreateLoad(I64, Idx64Ptr(Acc, SvJ, "pfd.sva.p"), "pfd.svv");
  B.CreateStore(SvVal, Idx64Ptr(SaveL, SvJ, "pfd.svs.p"));
  llvm::Value *SvNext = B.CreateAdd(SvJ, B.getInt32(1), "pfd.svj.n");
  SvJ->addIncoming(SvNext, SaveLBB);
  Side->addIncoming(B.getInt32(1), SaveLBB);
  B.CreateCondBr(B.CreateICmpEQ(SvNext, B.getInt32(kPfLimbs), "pfd.svdone"),
                 SideHeadBB, SaveLBB);

  // Constant-time limb equality check SaveL[0..7] == Acc[0..7].
  B.SetInsertPoint(CmpPrepBB);
  B.CreateBr(CmpLoopBB);

  B.SetInsertPoint(CmpLoopBB);
  llvm::PHINode *CmpJ = B.CreatePHI(I32, 2, "pfd.qj");
  llvm::PHINode *CmpDiff = B.CreatePHI(I64, 2, "pfd.qdiff");
  CmpJ->addIncoming(B.getInt32(0), CmpPrepBB);
  CmpDiff->addIncoming(llvm::ConstantInt::get(I64, 0), CmpPrepBB);
  llvm::Value *QAcc =
      B.CreateLoad(I64, Idx64Ptr(Acc, CmpJ, "pfd.qa.p"), "pfd.qa");
  llvm::Value *QSave =
      B.CreateLoad(I64, Idx64Ptr(SaveL, CmpJ, "pfd.qs.p"), "pfd.qs");
  llvm::Value *QNextDiff = B.CreateOr(
      CmpDiff, B.CreateXor(QAcc, QSave, "pfd.qx"), "pfd.qdn");
  llvm::Value *CmpJNext = B.CreateAdd(CmpJ, B.getInt32(1), "pfd.qj.n");
  CmpJ->addIncoming(CmpJNext, CmpLoopBB);
  CmpDiff->addIncoming(QNextDiff, CmpLoopBB);
  B.CreateCondBr(B.CreateICmpEQ(CmpJNext, B.getInt32(kPfLimbs), "pfd.qdone"),
                 RetBB, CmpLoopBB);

  B.SetInsertPoint(RetBB);
  B.CreateRet(
      B.CreateICmpEQ(QNextDiff, llvm::ConstantInt::get(I64, 0), "pfd.eq"));
  pfAttachDynEqLayout(Fn, Layout);

  if (llvm::verifyFunction(*Fn, &llvm::errs())) {
    Fn->eraseFromParent();
    CreatedNew = false;
    return nullptr;
  }
  CreatedNew = true;
  return Fn;
}

// Shared per-module conjugated 2-round quadratic SPN + `@__lyra_pf_dyneq`
// dynamic equality helper (`@__lyra_pf_dyneq_spn`):
//   internal fastcc i1 @__lyra_pf_dyneq_spn(
//       i32 LLoA, i32 LLoB, i32 LHiA, i32 LHiB,
//       i32 RLoA, i32 RLoB, i32 RHiA, i32 RHiB,
//       i64 DynEnt64, i32 TagDelta32, ptr readonly noalias nonnull ParamGV)
// Evaluates 4-way Boolean cross-pairing -> per-side conjugated Q32 SPN ->
// 64-bit dynamic rotation -> per-side conjugated Q64 SPN -> TagDelta folding ->
// `@__lyra_pf_dyneq`, deduplicating ~700 IR instructions per VM/non-VM site.
inline llvm::Function *getOrCreatePointFunctionDynEqSpnHelper(
    llvm::Module &M, uint64_t Seed, bool CanBarrier, bool &CreatedNew,
    llvm::Function *&CreatedDynEq) {
  CreatedNew = false;
  CreatedDynEq = nullptr;
  if (llvm::Function *Existing = M.getFunction(kPfDynEqSpnHelperName))
    return Existing;

  bool DynEqNew = false;
  llvm::Function *DynEqFn = getOrCreatePointFunctionDynEqHelper(M, Seed, DynEqNew);
  if (!DynEqFn)
    return nullptr;
  if (DynEqNew)
    CreatedDynEq = DynEqFn;

  llvm::LLVMContext &C = M.getContext();
  llvm::IntegerType *I1 = llvm::Type::getInt1Ty(C);
  llvm::IntegerType *I32 = llvm::Type::getInt32Ty(C);
  llvm::IntegerType *I64 = llvm::Type::getInt64Ty(C);
  llvm::PointerType *PtrTy = llvm::PointerType::get(C, 0);
  llvm::FunctionType *FnTy = llvm::FunctionType::get(
      I1, {I32, I32, I32, I32, I32, I32, I32, I32, I64, I32, PtrTy}, false);
  llvm::Function *Fn = llvm::Function::Create(
      FnTy, llvm::GlobalValue::InternalLinkage, kPfDynEqSpnHelperName, &M);
  Fn->setCallingConv(llvm::CallingConv::Fast);
  Fn->addFnAttr(llvm::Attribute::NoUnwind);
  Fn->addFnAttr(llvm::Attribute::WillReturn);
  Fn->addFnAttr(llvm::Attribute::NoInline);
  Fn->addFnAttr(llvm::Attribute::getWithMemoryEffects(
      C, llvm::MemoryEffects::argMemOnly(llvm::ModRefInfo::Ref)));
  Fn->addFnAttr("lyra.runtime");
  Fn->addParamAttr(10, llvm::Attribute::ReadOnly);
  Fn->addParamAttr(10, llvm::Attribute::NoAlias);
  Fn->addParamAttr(10, llvm::Attribute::NonNull);

  auto *EntryBB = llvm::BasicBlock::Create(C, "spn.entry", Fn);
  auto *SideHeadBB = llvm::BasicBlock::Create(C, "spn.side", Fn);
  auto *HalfHeadBB = llvm::BasicBlock::Create(C, "spn.half", Fn);
  auto *KoggeHeadBB = llvm::BasicBlock::Create(C, "spn.kogge", Fn);
  auto *HalfLatchBB = llvm::BasicBlock::Create(C, "spn.half.end", Fn);
  auto *Side64BB = llvm::BasicBlock::Create(C, "spn.side64", Fn);
  auto *DoneBB = llvm::BasicBlock::Create(C, "spn.done", Fn);
  llvm::IRBuilder<llvm::NoFolder> B(EntryBB);

  llvm::Value *LLoA = Fn->getArg(0);
  llvm::Value *LLoB = Fn->getArg(1);
  llvm::Value *LHiA = Fn->getArg(2);
  llvm::Value *LHiB = Fn->getArg(3);
  llvm::Value *RLoA = Fn->getArg(4);
  llvm::Value *RLoB = Fn->getArg(5);
  llvm::Value *RHiA = Fn->getArg(6);
  llvm::Value *RHiB = Fn->getArg(7);
  llvm::Value *DynEnt64 = Fn->getArg(8);
  llvm::Value *TagDelta32 = Fn->getArg(9);
  llvm::Value *ParamGV = Fn->getArg(10);

  PfCsprng Rng = PfCsprng::derive("lyra.pf.dyneq.spn.v1", Seed, 0, 0);
  auto RandOdd64 = [&](uint64_t Fallback) -> uint64_t {
    uint64_t V = Rng.nextU64() | UINT64_C(1);
    return V == 1 ? Fallback : V;
  };
  auto MakeBar32 = [&](llvm::Value *V, const char *Nm) -> llvm::Value * {
    if (!CanBarrier)
      return V;
    llvm::FunctionType *BarTy = llvm::FunctionType::get(I32, {I32}, false);
    llvm::InlineAsm *Bar = llvm::InlineAsm::get(BarTy, "", "=r,0", false);
    llvm::CallInst *CI = B.CreateCall(BarTy, Bar, {V}, Nm);
    CI->setDoesNotAccessMemory();
    CI->setDoesNotThrow();
    CI->addFnAttr(llvm::Attribute::WillReturn);
    return CI;
  };
  auto MakeBar64 = [&](llvm::Value *V, const char *Nm) -> llvm::Value * {
    if (!CanBarrier)
      return V;
    llvm::FunctionType *BarTy = llvm::FunctionType::get(I64, {I64}, false);
    llvm::InlineAsm *Bar = llvm::InlineAsm::get(BarTy, "", "=r,0", false);
    llvm::CallInst *CI = B.CreateCall(BarTy, Bar, {V}, Nm);
    CI->setDoesNotAccessMemory();
    CI->setDoesNotThrow();
    CI->addFnAttr(llvm::Attribute::WillReturn);
    return CI;
  };
  auto Derive64 = [&](uint64_t Fallback) -> llvm::Value * {
    llvm::Value *Tm = B.CreateMul(
        DynEnt64, llvm::ConstantInt::get(I64, RandOdd64(Fallback)), "spn.dm");
    return B.CreateXor(Tm, llvm::ConstantInt::get(I64, Rng.nextU64()),
                       "spn.dv");
  };
  llvm::Value *Sh32 = llvm::ConstantInt::get(I64, 32);
  auto Split32 = [&](llvm::Value *V64, const char *LoNm,
                     const char *HiNm) -> std::pair<llvm::Value *, llvm::Value *> {
    llvm::Value *Lo = B.CreateTrunc(V64, I32, LoNm);
    llvm::Value *Hi =
        B.CreateTrunc(B.CreateLShr(V64, Sh32, "spn.hs"), I32, HiNm);
    return {Lo, Hi};
  };
  auto EmitModInv = [&](llvm::Value *OddM, llvm::IntegerType *ITy,
                        unsigned Steps, const char *Nm) -> llvm::Value * {
    llvm::Value *Two = llvm::ConstantInt::get(ITy, 2);
    llvm::Value *Inv = OddM;
    for (unsigned S = 0; S != Steps; ++S) {
      llvm::Value *Prod = B.CreateMul(OddM, Inv, Nm);
      Inv = B.CreateMul(Inv, B.CreateSub(Two, Prod, Nm), Nm);
    }
    return ITy == I64 ? MakeBar64(Inv, Nm) : MakeBar32(Inv, Nm);
  };
  auto ConjugateQuad =
      [&](llvm::Value *TwoC2, llvm::Value *C1, llvm::Value *C0,
          llvm::Value *OddM, llvm::Value *ShiftA, llvm::IntegerType *ITy,
          unsigned Steps) -> std::tuple<llvm::Value *, llvm::Value *, llvm::Value *> {
    auto BarW = [&](llvm::Value *V, const char *Nm) -> llvm::Value * {
      return ITy == I64 ? MakeBar64(V, Nm) : MakeBar32(V, Nm);
    };
    llvm::Value *Inv = EmitModInv(OddM, ITy, Steps, "spn.inv");
    llvm::Value *Inv2 = B.CreateMul(Inv, Inv, "spn.inv2");
    llvm::Value *BVal = B.CreateMul(Inv, ShiftA, "spn.cb");
    llvm::Value *TwoC2C = BarW(B.CreateMul(TwoC2, Inv2, "spn.c2c"), "spn.c2cb");
    llvm::Value *TwoC2IB =
        B.CreateMul(B.CreateMul(TwoC2, Inv, "spn.c2i"), BVal, "spn.c2ib");
    llvm::Value *C1C = BarW(
        B.CreateSub(B.CreateMul(C1, Inv, "spn.c1i"),
                    B.CreateShl(TwoC2IB, llvm::ConstantInt::get(ITy, 1),
                                "spn.c2ib2"),
                    "spn.c1c"),
        "spn.c1cb");
    llvm::Value *C0C = BarW(
        B.CreateAdd(
            B.CreateSub(B.CreateMul(TwoC2, B.CreateMul(BVal, BVal, "spn.cb2"),
                                    "spn.c0q"),
                        B.CreateMul(C1, BVal, "spn.c0l"), "spn.c0d"),
            C0, "spn.c0c"),
        "spn.c0cb");
    return {TwoC2C, C1C, C0C};
  };

  // Derive shared per-invocation 64-bit and 32-bit SPN key material once.
  llvm::Value *XorK = MakeBar64(Derive64(11), "spn.xk");
  llvm::Value *Rot64 = B.CreateOr(
      B.CreateLShr(DynEnt64, llvm::ConstantInt::get(I64, 57), "spn.rts"),
      llvm::ConstantInt::get(I64, 1), "spn.rot");
  llvm::Value *MulK = MakeBar64(
      B.CreateOr(Derive64(13), llvm::ConstantInt::get(I64, 1), "spn.mko"),
      "spn.mk");
  llvm::Value *AddK = Derive64(17);
  llvm::Value *ReMaskL = MakeBar64(Derive64(19), "spn.rml");
  llvm::Value *ReMaskR = MakeBar64(Derive64(23), "spn.rmr");
  llvm::Value *AddL1 = MakeBar64(Derive64(29), "spn.al1");
  llvm::Value *AddR1 = MakeBar64(Derive64(31), "spn.ar1");
  llvm::Value *QuadC2_64 = MakeBar64(
      B.CreateShl(B.CreateOr(Derive64(37), llvm::ConstantInt::get(I64, 1),
                             "spn.q2o"),
                  llvm::ConstantInt::get(I64, 1), "spn.q2s"),
      "spn.q2");
  llvm::Value *Shift64 = Derive64(41);
  llvm::Value *Sh64L1 = MakeBar64(Derive64(43), "spn.shl1");
  llvm::Value *Sh64L2 =
      MakeBar64(B.CreateSub(Shift64, Sh64L1, "spn.shl2"), "spn.shl2b");
  llvm::Value *Sh64R1 = MakeBar64(Derive64(47), "spn.shr1");
  llvm::Value *Sh64R2 =
      MakeBar64(B.CreateSub(Shift64, Sh64R1, "spn.shr2"), "spn.shr2b");
  llvm::Value *ReAdd64L = MakeBar64(Derive64(53), "spn.ral");
  llvm::Value *ReAdd64R = MakeBar64(Derive64(59), "spn.rar");

  auto [C2LoR, C2HiR] = Split32(Derive64(61), "spn.q32c2l", "spn.q32c2h");
  auto [C1LoR, C1HiR] = Split32(Derive64(67), "spn.q32c1l", "spn.q32c1h");
  auto [Q32C0Lo, Q32C0Hi] = Split32(Derive64(71), "spn.q32c0l", "spn.q32c0h");
  auto [Q32ShLo, Q32ShHi] = Split32(Derive64(73), "spn.q32shl", "spn.q32shh");
  llvm::Value *Q32TwoC2Lo = MakeBar32(
      B.CreateShl(B.CreateOr(C2LoR, llvm::ConstantInt::get(I32, 1),
                             "spn.q32l2o"),
                  llvm::ConstantInt::get(I32, 1), "spn.q32l2s"),
      "spn.q32l2");
  llvm::Value *Q32TwoC2Hi = MakeBar32(
      B.CreateShl(B.CreateOr(C2HiR, llvm::ConstantInt::get(I32, 1),
                             "spn.q32h2o"),
                  llvm::ConstantInt::get(I32, 1), "spn.q32h2s"),
      "spn.q32h2");
  llvm::Value *Q32C1Lo = MakeBar32(
      B.CreateOr(C1LoR, llvm::ConstantInt::get(I32, 1), "spn.q32l1o"),
      "spn.q32l1");
  llvm::Value *Q32C1Hi = MakeBar32(
      B.CreateOr(C1HiR, llvm::ConstantInt::get(I32, 1), "spn.q32h1o"),
      "spn.q32h1");

  llvm::Value *XorKLo = MakeBar32(B.CreateTrunc(XorK, I32, "spn.xkl"), "spn.xklb");
  llvm::Value *XorKHi = MakeBar32(
      B.CreateTrunc(B.CreateLShr(XorK, Sh32, "spn.xkhs"), I32, "spn.xkh"),
      "spn.xkhb");
  llvm::Value *ReLoL = B.CreateTrunc(ReMaskL, I32, "spn.rmlol");
  llvm::Value *ReHiL =
      B.CreateTrunc(B.CreateLShr(ReMaskL, Sh32, "spn.rmhsl"), I32, "spn.rmhil");
  llvm::Value *ReLoR = B.CreateTrunc(ReMaskR, I32, "spn.rmlor");
  llvm::Value *ReHiR =
      B.CreateTrunc(B.CreateLShr(ReMaskR, Sh32, "spn.rmhsr"), I32, "spn.rmhir");
  llvm::Value *KLoL = MakeBar32(B.CreateXor(XorKLo, ReLoL, "spn.klol"), "spn.klolb");
  llvm::Value *KLoR = MakeBar32(B.CreateXor(XorKLo, ReLoR, "spn.klor"), "spn.klorb");
  llvm::Value *KHiL = MakeBar32(B.CreateXor(XorKHi, ReHiL, "spn.khil"), "spn.khilb");
  llvm::Value *KHiR = MakeBar32(B.CreateXor(XorKHi, ReHiR, "spn.khir"), "spn.khirb");

  llvm::Value *PLoA = MakeBar32(B.CreateXor(LLoA, KLoL, "spn.ploa0"), "spn.ploa");
  llvm::Value *PLoB = MakeBar32(B.CreateXor(RLoB, ReLoL, "spn.plob0"), "spn.plob");
  llvm::Value *QLoA = MakeBar32(B.CreateXor(RLoA, KLoR, "spn.qloa0"), "spn.qloa");
  llvm::Value *QLoB = MakeBar32(B.CreateXor(LLoB, ReLoR, "spn.qlob0"), "spn.qlob");
  llvm::Value *PHiA = MakeBar32(B.CreateXor(LHiA, KHiL, "spn.phia0"), "spn.phia");
  llvm::Value *PHiB = MakeBar32(B.CreateXor(RHiB, ReHiL, "spn.phib0"), "spn.phib");
  llvm::Value *QHiA = MakeBar32(B.CreateXor(RHiA, KHiR, "spn.qhia0"), "spn.qhia");
  llvm::Value *QHiB = MakeBar32(B.CreateXor(LHiB, ReHiR, "spn.qhib0"), "spn.qhib");

  llvm::Value *SeedLLo = Derive64(83);
  llvm::Value *SeedLHi = Derive64(89);
  llvm::Value *SeedRLo = Derive64(97);
  llvm::Value *SeedRHi = Derive64(101);
  llvm::Value *ConjLLo = Derive64(131);
  llvm::Value *ConjRLo = Derive64(137);
  llvm::Value *ConjLHi = Derive64(139);
  llvm::Value *ConjRHi = Derive64(149);
  llvm::Value *M64L = MakeBar64(
      B.CreateOr(Derive64(157), llvm::ConstantInt::get(I64, 1), "spn.m64lo"),
      "spn.m64l");
  llvm::Value *A64L = MakeBar64(Derive64(163), "spn.a64l");
  llvm::Value *M64R = MakeBar64(
      B.CreateOr(Derive64(167), llvm::ConstantInt::get(I64, 1), "spn.m64ro"),
      "spn.m64r");
  llvm::Value *A64R = MakeBar64(Derive64(173), "spn.a64r");
  llvm::Value *A64_1L = MakeBar64(Derive64(151), "spn.a641l");
  llvm::Value *A64_1R = MakeBar64(Derive64(155), "spn.a641r");
  uint64_t MixRMul = RandOdd64(79);
  uint64_t A1Mul = RandOdd64(109);
  B.CreateBr(SideHeadBB);

  // Outer 2-side loop (Side == 0 -> Left, Side == 1 -> Right) sharing one
  // conjugated Q32 + Kogge-Stone A2B + conjugated Q64 SPN body (~4x smaller).
  B.SetInsertPoint(SideHeadBB);
  llvm::PHINode *SidePhi = B.CreatePHI(I1, 2, "spn.side.v");
  llvm::PHINode *SavedLA = B.CreatePHI(I64, 2, "spn.sav.la");
  llvm::PHINode *SavedLB = B.CreatePHI(I64, 2, "spn.sav.lb");
  SidePhi->addIncoming(llvm::ConstantInt::get(I1, 0), EntryBB);
  SavedLA->addIncoming(llvm::ConstantInt::get(I64, 0), EntryBB);
  SavedLB->addIncoming(llvm::ConstantInt::get(I64, 0), EntryBB);

  llvm::Value *SLoA = B.CreateSelect(SidePhi, QLoA, PLoA, "spn.sloa");
  llvm::Value *SLoB = B.CreateSelect(SidePhi, QLoB, PLoB, "spn.slob");
  llvm::Value *SHiA = B.CreateSelect(SidePhi, QHiA, PHiA, "spn.shia");
  llvm::Value *SHiB = B.CreateSelect(SidePhi, QHiB, PHiB, "spn.shib");
  llvm::Value *SSeedLo = B.CreateSelect(SidePhi, SeedRLo, SeedLLo, "spn.sslo");
  llvm::Value *SSeedHi = B.CreateSelect(SidePhi, SeedRHi, SeedLHi, "spn.sshi");
  llvm::Value *SConjLo = B.CreateSelect(SidePhi, ConjRLo, ConjLLo, "spn.sclo");
  llvm::Value *SConjHi = B.CreateSelect(SidePhi, ConjRHi, ConjLHi, "spn.schi");
  B.CreateBr(HalfHeadBB);

  // Inner 2-half loop (Half == 0 -> Lo32, Half == 1 -> Hi32).
  B.SetInsertPoint(HalfHeadBB);
  llvm::PHINode *HalfPhi = B.CreatePHI(I1, 2, "spn.half.v");
  llvm::PHINode *SavedLo0 = B.CreatePHI(I32, 2, "spn.sav.lo0");
  llvm::PHINode *SavedLo1 = B.CreatePHI(I32, 2, "spn.sav.lo1");
  HalfPhi->addIncoming(llvm::ConstantInt::get(I1, 0), SideHeadBB);
  SavedLo0->addIncoming(llvm::ConstantInt::get(I32, 0), SideHeadBB);
  SavedLo1->addIncoming(llvm::ConstantInt::get(I32, 0), SideHeadBB);

  llvm::Value *TA = B.CreateSelect(HalfPhi, SHiA, SLoA, "spn.ta");
  llvm::Value *TB = B.CreateSelect(HalfPhi, SHiB, SLoB, "spn.tb");
  llvm::Value *TwoC2 =
      B.CreateSelect(HalfPhi, Q32TwoC2Hi, Q32TwoC2Lo, "spn.tc2");
  llvm::Value *C1 = B.CreateSelect(HalfPhi, Q32C1Hi, Q32C1Lo, "spn.tc1");
  llvm::Value *C0 = B.CreateSelect(HalfPhi, Q32C0Hi, Q32C0Lo, "spn.tc0");
  llvm::Value *Sh32K = B.CreateSelect(HalfPhi, Q32ShHi, Q32ShLo, "spn.tsh");
  llvm::Value *SideSeed64 =
      B.CreateSelect(HalfPhi, SSeedHi, SSeedLo, "spn.tseed");
  llvm::Value *Conj64 = B.CreateSelect(HalfPhi, SConjHi, SConjLo, "spn.tconj");

  auto [MRaw, ShiftA] = Split32(Conj64, "spn.mr", "spn.sa");
  llvm::Value *MOdd = MakeBar32(
      B.CreateOr(MRaw, llvm::ConstantInt::get(I32, 1), "spn.mo"), "spn.mob");
  llvm::Value *NegM = MakeBar32(
      B.CreateSub(llvm::ConstantInt::get(I32, 0), MOdd, "spn.nm"), "spn.nmb");
  auto [TwoC2C, C1C, C0C] = ConjugateQuad(TwoC2, C1, C0, MOdd, ShiftA, I32, 4);
  auto [Sh1, C0A] = Split32(SideSeed64, "spn.qsh1", "spn.qc0a");
  llvm::Value *Sh1B = MakeBar32(Sh1, "spn.qsh1b");
  llvm::Value *Sh2B =
      MakeBar32(B.CreateSub(Sh32K, Sh1B, "spn.qsh2"), "spn.qsh2b");
  llvm::Value *C0AB = MakeBar32(C0A, "spn.qc0ab");
  llvm::Value *C0BB =
      MakeBar32(B.CreateSub(C0C, C0AB, "spn.qc0b"), "spn.qc0bb");
  llvm::Value *MixR = B.CreateMul(
      SideSeed64, llvm::ConstantInt::get(I64, MixRMul), "spn.qmr");
  auto [ReAdd32, ReBool32] = Split32(MixR, "spn.qra", "spn.qrb");
  llvm::Value *ReAddB = MakeBar32(ReAdd32, "spn.qrab");
  llvm::Value *ReBoolB = MakeBar32(ReBool32, "spn.qrbb");
  llvm::Value *A1 = MakeBar32(
      B.CreateTrunc(B.CreateMul(Conj64, llvm::ConstantInt::get(I64, A1Mul),
                                "spn.a1m"),
                    I32, "spn.a1"),
      "spn.a1b");
  llvm::Value *A2 = MakeBar32(B.CreateSub(ShiftA, A1, "spn.a2"), "spn.a2b");
  llvm::Value *Off1 = MakeBar32(
      B.CreateAdd(B.CreateMul(MOdd, Sh1B, "spn.ms1"), A1, "spn.o1"),
      "spn.o1b");
  llvm::Value *Off2 = MakeBar32(
      B.CreateAdd(B.CreateMul(MOdd, Sh2B, "spn.ms2"), A2, "spn.o2"),
      "spn.o2b");
  llvm::Value *U1 = MakeBar32(
      B.CreateAdd(B.CreateMul(MOdd, B.CreateOr(TA, TB, "spn.qor"), "spn.mor"),
                  Off1, "spn.qu0"),
      "spn.qu0b");
  llvm::Value *W1 = MakeBar32(
      B.CreateAdd(
          B.CreateMul(NegM, B.CreateAnd(TA, TB, "spn.qand"), "spn.mand"), Off2,
          "spn.qw0"),
      "spn.qw0b");
  llvm::Value *U2 = B.CreateMul(U1, U1, "spn.qu2");
  llvm::Value *TwoUW = B.CreateShl(B.CreateMul(U1, W1, "spn.quw"),
                                   llvm::ConstantInt::get(I32, 1), "spn.q2uw");
  llvm::Value *W2 = B.CreateMul(W1, W1, "spn.qw2");
  llvm::Value *QA = MakeBar32(
      B.CreateAdd(
          B.CreateAdd(B.CreateMul(TwoC2C, B.CreateAdd(U2, TwoUW, "spn.qs1"),
                                  "spn.qqa"),
                      B.CreateMul(C1C, U1, "spn.qla"), "spn.qa0"),
          B.CreateAdd(C0AB, ReAddB, "spn.qa1"), "spn.qa"),
      "spn.qab");
  llvm::Value *QB = MakeBar32(
      B.CreateAdd(
          B.CreateAdd(B.CreateMul(TwoC2C, W2, "spn.qqb"),
                      B.CreateMul(C1C, W1, "spn.qlb"), "spn.qb0"),
          B.CreateSub(C0BB, ReAddB, "spn.qb1"), "spn.qb"),
      "spn.qbb");
  llvm::Value *KUF = B.CreateFreeze(QA, "spn.kuf");
  llvm::Value *KWF = B.CreateFreeze(QB, "spn.kwf");
  llvm::Value *KP0 = B.CreateXor(KUF, KWF, "spn.kp0");
  llvm::Value *KG0 = B.CreateAnd(KUF, KWF, "spn.kg0");
  B.CreateBr(KoggeHeadBB);

  // 5-step Kogge-Stone A2B loop (D = 1, 2, 4, 8, 16).
  B.SetInsertPoint(KoggeHeadBB);
  llvm::PHINode *KDist = B.CreatePHI(I32, 2, "spn.kd");
  llvm::PHINode *KPPhi = B.CreatePHI(I32, 2, "spn.kp");
  llvm::PHINode *KGPhi = B.CreatePHI(I32, 2, "spn.kg");
  KDist->addIncoming(llvm::ConstantInt::get(I32, 1), HalfHeadBB);
  KPPhi->addIncoming(KP0, HalfHeadBB);
  KGPhi->addIncoming(KG0, HalfHeadBB);
  llvm::Value *KGSh = B.CreateShl(KGPhi, KDist, "spn.kgs");
  llvm::Value *KGNext =
      B.CreateOr(KGPhi, B.CreateAnd(KPPhi, KGSh, "spn.kpg"), "spn.kgn");
  llvm::Value *KPSh = B.CreateShl(KPPhi, KDist, "spn.kps");
  llvm::Value *KPNext = B.CreateAnd(KPPhi, KPSh, "spn.kpn");
  llvm::Value *KDistNext =
      B.CreateShl(KDist, llvm::ConstantInt::get(I32, 1), "spn.kdn");
  KDist->addIncoming(KDistNext, KoggeHeadBB);
  KPPhi->addIncoming(KPNext, KoggeHeadBB);
  KGPhi->addIncoming(KGNext, KoggeHeadBB);
  B.CreateCondBr(
      B.CreateICmpUGE(KDistNext, llvm::ConstantInt::get(I32, 32), "spn.kdone"),
      HalfLatchBB, KoggeHeadBB);

  B.SetInsertPoint(HalfLatchBB);
  llvm::Value *Carry =
      B.CreateShl(KGNext, llvm::ConstantInt::get(I32, 1), "spn.kc");
  llvm::Value *P0M = MakeBar32(B.CreateXor(KP0, ReBoolB, "spn.kpm"), "spn.kpmb");
  llvm::Value *HalfOut0 =
      MakeBar32(B.CreateXor(P0M, Carry, "spn.kv"), "spn.kvb");
  llvm::Value *HalfOut1 = ReBoolB;
  HalfPhi->addIncoming(llvm::ConstantInt::get(I1, 1), HalfLatchBB);
  SavedLo0->addIncoming(HalfOut0, HalfLatchBB);
  SavedLo1->addIncoming(HalfOut1, HalfLatchBB);
  B.CreateCondBr(HalfPhi, Side64BB, HalfHeadBB);

  // Per-side 64-bit dynamic rotation + conjugated Q64 SPN.
  B.SetInsertPoint(Side64BB);
  llvm::Function *Fshl64 =
      llvm::Intrinsic::getOrInsertDeclaration(&M, llvm::Intrinsic::fshl, {I64});
  llvm::Value *T0 = MakeBar64(
      B.CreateOr(
          B.CreateShl(B.CreateZExt(HalfOut0, I64, "spn.thz"), Sh32, "spn.ths"),
          B.CreateZExt(SavedLo0, I64, "spn.tlz"), "spn.t0"),
      "spn.t0b");
  llvm::Value *S0 = MakeBar64(
      B.CreateOr(
          B.CreateShl(B.CreateZExt(HalfOut1, I64, "spn.shz"), Sh32, "spn.shs"),
          B.CreateZExt(SavedLo1, I64, "spn.slz"), "spn.s0"),
      "spn.s0b");
  llvm::Value *TR =
      MakeBar64(B.CreateCall(Fshl64, {T0, T0, Rot64}, "spn.tr"), "spn.trb");
  llvm::Value *SR =
      MakeBar64(B.CreateCall(Fshl64, {S0, S0, Rot64}, "spn.sr"), "spn.srb");
  llvm::Value *Sh64_1 = B.CreateSelect(SidePhi, Sh64R1, Sh64L1, "spn.s64.1");
  llvm::Value *Sh64_2 = B.CreateSelect(SidePhi, Sh64R2, Sh64L2, "spn.s64.2");
  llvm::Value *ReAdd = B.CreateSelect(SidePhi, ReAdd64R, ReAdd64L, "spn.s64.ra");
  llvm::Value *AddSplit1 = B.CreateSelect(SidePhi, AddR1, AddL1, "spn.s64.a1");
  llvm::Value *M64Odd = B.CreateSelect(SidePhi, M64R, M64L, "spn.s64.m");
  llvm::Value *A64 = B.CreateSelect(SidePhi, A64R, A64L, "spn.s64.a");
  llvm::Value *A64_1 = B.CreateSelect(SidePhi, A64_1R, A64_1L, "spn.s64.a641");

  auto [Q2C64, MulKC64, AddKC64] =
      ConjugateQuad(QuadC2_64, MulK, AddK, M64Odd, A64, I64, 5);
  llvm::Value *NegM64 = MakeBar64(
      B.CreateSub(llvm::ConstantInt::get(I64, 0), M64Odd, "spn.nm64"),
      "spn.nm64b");
  llvm::Value *A64_2 =
      MakeBar64(B.CreateSub(A64, A64_1, "spn.a642"), "spn.a642b");
  llvm::Value *Off64_1 = MakeBar64(
      B.CreateAdd(B.CreateMul(M64Odd, Sh64_1, "spn.m64s1"), A64_1, "spn.o641"),
      "spn.o641b");
  llvm::Value *Off64_2 = MakeBar64(
      B.CreateAdd(B.CreateMul(M64Odd, Sh64_2, "spn.m64s2"), A64_2, "spn.o642"),
      "spn.o642b");
  llvm::Value *U64 = MakeBar64(
      B.CreateAdd(
          B.CreateMul(M64Odd, B.CreateOr(TR, SR, "spn.or64"), "spn.m64or"),
          Off64_1, "spn.aa"),
      "spn.aab");
  llvm::Value *W64 = MakeBar64(
      B.CreateAdd(
          B.CreateMul(NegM64, B.CreateAnd(TR, SR, "spn.an64"), "spn.m64an"),
          Off64_2, "spn.ab"),
      "spn.abb");
  llvm::Value *AddC2 =
      MakeBar64(B.CreateSub(AddKC64, AddSplit1, "spn.ac2"), "spn.ac2b");
  llvm::Value *U2_64 = B.CreateMul(U64, U64, "spn.u2");
  llvm::Value *TwoUW64 = B.CreateShl(B.CreateMul(U64, W64, "spn.uw"),
                                     llvm::ConstantInt::get(I64, 1), "spn.2uw");
  llvm::Value *W2_64 = B.CreateMul(W64, W64, "spn.w2");
  llvm::Value *SideOutA = MakeBar64(
      B.CreateAdd(
          B.CreateAdd(B.CreateMul(Q2C64, B.CreateAdd(U2_64, TwoUW64, "spn.qsum"),
                                  "spn.qma"),
                      B.CreateMul(U64, MulKC64, "spn.ma"), "spn.oa0"),
          B.CreateAdd(AddSplit1, ReAdd, "spn.oa1"), "spn.oa"),
      "spn.oab");
  llvm::Value *SideOutB = MakeBar64(
      B.CreateAdd(B.CreateAdd(B.CreateMul(Q2C64, W2_64, "spn.qmb"),
                              B.CreateMul(W64, MulKC64, "spn.mb"), "spn.ob0"),
                  B.CreateSub(AddC2, ReAdd, "spn.ob1"), "spn.ob"),
      "spn.obb");
  SidePhi->addIncoming(llvm::ConstantInt::get(I1, 1), Side64BB);
  SavedLA->addIncoming(SideOutA, Side64BB);
  SavedLB->addIncoming(SideOutB, Side64BB);
  B.CreateCondBr(SidePhi, DoneBB, SideHeadBB);

  B.SetInsertPoint(DoneBB);
  llvm::Value *OutLAFold = B.CreateAdd(
      SavedLA, B.CreateZExt(TagDelta32, I64, "spn.tdz"), "spn.tda");
  llvm::CallInst *EqCall = B.CreateCall(
      DynEqFn, {OutLAFold, SavedLB, SideOutA, SideOutB, ParamGV}, "spn.eq");
  EqCall->setCallingConv(DynEqFn->getCallingConv());
  llvm::Value *TagOk =
      B.CreateICmpEQ(TagDelta32, llvm::ConstantInt::get(I32, 0), "spn.td0");
  B.CreateRet(B.CreateAnd(EqCall, TagOk, "spn.tdeq"));

  if (llvm::verifyFunction(*Fn, &llvm::errs())) {
    Fn->eraseFromParent();
    if (CreatedDynEq && CreatedDynEq->use_empty()) {
      CreatedDynEq->eraseFromParent();
      CreatedDynEq = nullptr;
    }
    CreatedNew = false;
    return nullptr;
  }
  CreatedNew = true;
  return Fn;
}

} // namespace lyra
#endif
