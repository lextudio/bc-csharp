using System;
using System.Diagnostics;

using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Math.EC.Rfc7748
{
    using F = X448Field;
    partial class X448
    {

        /// <summary>Calculate the shared secret from a private key and the public value of the other party.</summary>
        /// <param name="k">The private key (scalar).</param>
        /// <param name="u">The u-coordinate of the input point.</param>
        /// <param name="r">The buffer to receive the result.</param>
        /// <returns>true if the result is not the all-zero value, false otherwise.</returns>
        public static bool CalculateAgreement(ReadOnlySpan<byte> k, ReadOnlySpan<byte> u, Span<byte> r)
        {
            r = r[..PointSize];
            ScalarMult(k, u, r);
            return !Arrays.AreAllZeroes(r);
        }

        /// <summary>Clamp a private key in place, as required by the algorithm.</summary>
        /// <param name="k">The private key to clamp.</param>
        public static void ClampPrivateKey(Span<byte> k)
        {
            if (k.Length != ScalarSize)
                throw new ArgumentException(nameof(k));

            k[0             ] &= 0xFC;
            k[ScalarSize - 1] |= 0x80;
        }

        private static void DecodeScalar(ReadOnlySpan<byte> k, uint[] n)
        {
            for (int i = 0; i < 14; ++i)
            {
                n[i] = F.Decode32(k[(i * 4)..]);
            }

            n[ 0] &= 0xFFFFFFFCU;
            n[13] |= 0x80000000U;
        }

        /// <summary>Generate a random private key.</summary>
        /// <param name="random">The source of randomness.</param>
        /// <param name="k">The buffer to receive the private key.</param>
        public static void GeneratePrivateKey(SecureRandom random, Span<byte> k)
        {
            if (random == null)
                throw new ArgumentNullException(nameof(random));
            if (k.Length != ScalarSize)
                throw new ArgumentException(nameof(k));

            random.NextBytes(k);

            ClampPrivateKey(k);
        }

        /// <summary>Generate the public key for a private key.</summary>
        /// <param name="k">The private key (scalar).</param>
        /// <param name="r">The buffer to receive the public key.</param>
        public static void GeneratePublicKey(ReadOnlySpan<byte> k, Span<byte> r) => ScalarMultBase(k, r);

        private static void PointDouble(uint[] x, uint[] z)
        {
            uint[] a = F.Create();
            uint[] b = F.Create();

            //F.Apm(x, z, a, b);
            F.Add(x, z, a);
            F.Sub(x, z, b);
            F.Sqr(a, a);
            F.Sqr(b, b);
            F.Mul(a, b, x);
            F.Sub(a, b, a);
            F.Mul(a, C_A24, z);
            F.Add(z, b, z);
            F.Mul(z, a, z);
        }

        /// <summary>Multiply a point by a scalar.</summary>
        /// <param name="k">The scalar.</param>
        /// <param name="u">The u-coordinate of the point.</param>
        /// <param name="r">The buffer to receive the result.</param>
        public static void ScalarMult(ReadOnlySpan<byte> k, ReadOnlySpan<byte> u, Span<byte> r)
        {
            // TODO[api] Exact length check
            if (k.Length < ScalarSize)
                throw new ArgumentException(nameof(k));
            // TODO[api] Exact length check
            if (u.Length < PointSize)
                throw new ArgumentException(nameof(u));
            // TODO[api] Exact length check
            if (r.Length < PointSize)
                throw new ArgumentException(nameof(r));

            uint[] n = new uint[14];    DecodeScalar(k, n);

            uint[] x1 = F.Create();     F.Decode448(u, x1);
            uint[] x2 = F.Create();     F.Copy(x1, 0, x2, 0);
            uint[] z2 = F.Create();     z2[0] = 1;
            uint[] x3 = F.Create();     x3[0] = 1;
            uint[] z3 = F.Create();

            uint[] t1 = F.Create();
            uint[] t2 = F.Create();

            Debug.Assert(n[13] >> 31 == 1U);

            int bit = 447, swap = 1;
            do
            {
                //F.Apm(x3, z3, t1, x3);
                F.Add(x3, z3, t1);
                F.Sub(x3, z3, x3);
                //F.Apm(x2, z2, z3, x2);
                F.Add(x2, z2, z3);
                F.Sub(x2, z2, x2);

                F.Mul(t1, x2, t1);
                F.Mul(x3, z3, x3);
                F.Sqr(z3, z3);
                F.Sqr(x2, x2);

                F.Sub(z3, x2, t2);
                F.Mul(t2, C_A24, z2);
                F.Add(z2, x2, z2);
                F.Mul(z2, t2, z2);
                F.Mul(x2, z3, x2);

                //F.Apm(t1, x3, x3, z3);
                F.Sub(t1, x3, z3);
                F.Add(t1, x3, x3);
                F.Sqr(x3, x3);
                F.Sqr(z3, z3);
                F.Mul(z3, x1, z3);

                --bit;

                int word = bit >> 5, shift = bit & 0x1F;
                int kt = (int)(n[word] >> shift) & 1;
                swap ^= kt;
                F.CSwap(swap, x2, x3);
                F.CSwap(swap, z2, z3);
                swap = kt;
            }
            while (bit >= 2);

            Debug.Assert(swap == 0);

            for (int i = 0; i < 2; ++i)
            {
                PointDouble(x2, z2);
            }

            F.Inv(z2, z2);
            F.Mul(x2, z2, x2);

            F.Normalize(x2);
            F.Encode(x2, r);
        }
        partial class Elligator2
        {

            private static void ConvertToU(uint[] u, uint[] y)
            {
                /*
                 * RFC 9380 defines the Elligator 2 map to edwards448 as the map to this curve followed by a
                 * 4-isogeny (RFC 7748 4.2). The 4-isogeny in the other direction, (x, y) -> u = (y / x)^2 as for
                 * ScalarMultBase, is its dual: applying one after the other multiplies by 4, i.e. by the cofactor.
                 * So we take the edwards448 map (or sum of maps) BEFORE its multiplication by the cofactor (as
                 * projective x and y, with x held in u on entry), and the dual isogeny then gives the result in
                 * the prime-order subgroup of this curve. For the neutral element x is zero, as is its "inverse",
                 * giving u = 0.
                 */
                F.Inv(u, u);
                F.Mul(u, y, u);
                F.Sqr(u, u);

                F.Normalize(u);
            }
        }
    }
}
