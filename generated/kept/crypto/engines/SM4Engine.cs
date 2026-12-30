using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class SM4Engine
    {
        private const int BlockSize = 16;

        // non-linear substitution tau.
        private static uint tau(uint A)
        {
            uint b0 = Sbox[A >> 24];
            uint b1 = Sbox[(A >> 16) & 0xFF];
            uint b2 = Sbox[(A >> 8) & 0xFF];
            uint b3 = Sbox[A & 0xFF];

            return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
        }

        private static uint L_ap(uint B)
        {
            return B ^ Integers.RotateLeft(B, 13) ^ Integers.RotateLeft(B, 23);
        }

        private uint T_ap(uint Z)
        {
            return L_ap(tau(Z));
        }

        // Linear substitution L
        private static uint L(uint B)
        {
            return B ^ Integers.RotateLeft(B, 2) ^ Integers.RotateLeft(B, 10) ^ Integers.RotateLeft(B, 18) ^ Integers.RotateLeft(B, 24);
        }

        // Mixer-substitution T
        private static uint T(uint Z)
        {
            return L(tau(Z));
        }
    }
}
