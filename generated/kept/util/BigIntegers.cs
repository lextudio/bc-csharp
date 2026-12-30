using System;
using System.IO;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.Raw;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Utilities
{
    partial class BigIntegers
    {

        private const int MaxIterations = 1000;

        // Hexadecimal value of the product of the 132 smallest odd primes from 3 to 751. SP 800-89 requires that an RSA
        // modulus have no factors smaller than 752; its example value r omits 751.
        private static readonly BigInteger SmallPrimesProduct = new BigInteger(
              "17b15f270460ec0c572736ed1a6c0e2486bfbba511125e2b3aea2eb072d86b322"
            + "244d85a1b287f5ec78edba5336836bc85c4eb7751f354aec8934acad6b94d6c02"
            + "6bdb5b93c297f050b377d12fee9b82210a0a84d8175a1448716b55514bbf26c48"
            + "33eb233d324f7912b95e2238c0bf9486271161eb6cd2d655fc43093333ef4e3e1",
            16);

        /// <summary>
        /// Write the magnitude of a non-negative BigInteger into a span of 32-bit words, least significant word first.
        /// </summary>
        /// <param name="n">The value to convert.</param>
        /// <param name="buf">The span to receive the words; unused high words are set to zero.</param>
        /// <exception cref="ArgumentException">
        /// The value is negative or does not fit in <paramref name="buf"/>.
        /// </exception>
        [CLSCompliant(false)]
        public static void AsUint32ArrayLittleEndian(BigInteger n, Span<uint> buf)
        {
            int uintsLength = n.GetLengthofUInt32Array();

            if (uintsLength > buf.Length)
                throw new ArgumentException("standard length exceeded", nameof(n));

            n.ToUInt32ArrayLittleEndian(buf);

            int sign = (int)buf[uintsLength - 1] >> 31;
            buf[uintsLength..].Fill((uint)sign);
        }

        /// <summary>
        /// Write the magnitude of a non-negative BigInteger into a span as a big-endian unsigned value, left-padded
        /// with zeros.
        /// </summary>
        /// <param name="n">The value to convert.</param>
        /// <param name="buf">The span to receive the bytes; its length determines the size of the encoding.</param>
        /// <exception cref="ArgumentException">
        /// The value is negative or does not fit in <paramref name="buf"/>.
        /// </exception>
        public static void AsUnsignedByteArray(BigInteger n, Span<byte> buf)
        {
            int bytesLength = n.GetLengthofByteArrayUnsigned();

            if (bytesLength > buf.Length)
                throw new ArgumentException("standard length exceeded", nameof(n));

            buf[..^bytesLength].Fill(0x00);
            n.ToByteArrayUnsigned(buf[^bytesLength..]);
        }

        /// <summary>
        /// Get the length in bytes of the two's complement encoding of a value, including a sign bit.
        /// </summary>
        /// <param name="n">The value.</param>
        /// <returns>The number of bytes required.</returns>
        public static int GetByteLength(BigInteger n)
        {
            return n.GetLengthofByteArray();
        }

        /// <summary>
        /// X^E mod M for odd M and X in [1, M), with the base blinded so that a chosen X cannot steer the timing.
        /// </summary>
        /// <remarks>
        /// For a fresh random v this computes (X * v)^E * (v^-1)^E. <see cref="BigInteger.ModPow"/> is not constant
        /// time, and with a fixed secret exponent its timing for chosen bases can be accumulated over many calls
        /// (Kocher 1996, Brumley and Boneh 2003); here neither exponentiation sees a base the caller of the enclosing
        /// operation knows. The exponent itself is not randomized: the operations it causes are the same on every
        /// call, so their count remains visible, but once. Costs two exponentiations and an inversion.
        /// </remarks>
        // TODO Replace by a constant-time exponentiation when one is available
        internal static BigInteger ModPowBaseBlinded(BigInteger M, BigInteger X, BigInteger E, SecureRandom random)
        {
            // zero cannot be blinded (the product with v stays zero), and ModMult below rejects X >= M
            if (X.SignValue <= 0)
                throw new ArgumentException("must be positive", nameof(X));

            // the blinding is only as good as v is secret, so v stays on the fixed-time helpers. For a prime M the
            // first v is always invertible; for a composite M, one sharing a factor with M is redrawn.
            BigInteger v, vInv;
            do
            {
                v = CreateRandomInRange(BigInteger.Two, M.Subtract(BigInteger.Two), random);
                vInv = ImplModOddInverse(M, v);
            }
            while (vInv == null);

            BigInteger blinded = ModMult(M, X, v).ModPow(E, M);
            BigInteger unblind = vInv.ModPow(E, M);

            return ModMult(M, blinded, unblind);
        }

        private static void CheckModOperands(BigInteger M, BigInteger X, BigInteger Y)
        {
            if (M.SignValue != 1)
                throw new ArithmeticException("BigInteger: modulus not positive");
            if (X.SignValue < 0 || X.CompareTo(M) >= 0 || Y.SignValue < 0 || Y.CompareTo(M) >= 0)
                throw new ArgumentException("'X' and 'Y' must be in the range [0, M)");
        }

        // z = x * y * R^-1 mod m, for R = 2^(32 * len) and x, y in [0, m); z may alias x or y. Coarsely integrated
        // operand scanning over a window of t (2 * len + 1 words) that moves up a word each step, in place of shifting
        // the accumulator: step i adds x * y[i], then the multiple of m that clears the window's bottom word. Every loop
        // runs a fixed number of times and no index depends on the values.
        private static void MontgomeryMultiply(int len, ReadOnlySpan<uint> x, ReadOnlySpan<uint> y,
            ReadOnlySpan<uint> m, uint mDash, Span<uint> t, Span<uint> z)
        {
            t.Clear();

            for (int i = 0; i < len; ++i)
            {
                // the window's top word has not been written yet, so it is zero
                Span<uint> w = t.Slice(i, len + 2);

                ulong c = (ulong)Nat.MulWordAddTo(len, y[i], x, w) + w[len];
                w[len] = (uint)c;
                w[len + 1] = (uint)(c >> 32);

                c = (ulong)Nat.MulWordAddTo(len, w[0] * mDash, m, w) + w[len];
                w[len] = (uint)c;
                w[len + 1] += (uint)(c >> 32);
            }

            // the result, below 2m, is in t[len..2len]: subtract m unless it is already below m, which is when the
            // subtraction goes negative and the top word is clear
            ReadOnlySpan<uint> r = t.Slice(len, len + 1);
            uint top = r[len];
            int borrow = Nat.Sub(len, r, m, z);
            int topSet = (int)((top | (0U - top)) >> 31);
            Nat.CMov(len, borrow & (topSet - 1), r, z);
        }

        private static void MontgomeryMultiply(int len, uint[] x, uint[] y, uint[] m, uint mDash, uint[] t, uint[] z)
        {
            Array.Clear(t, 0, t.Length);

            for (int i = 0; i < len; ++i)
            {
                // the window t[i..i+len+1]: its top word has not been written yet, so it is zero
                ulong c = (ulong)Nat.MulWordAddTo(len, y[i], x, 0, t, i) + t[i + len];
                t[i + len] = (uint)c;
                t[i + len + 1] = (uint)(c >> 32);

                c = (ulong)Nat.MulWordAddTo(len, t[i] * mDash, m, 0, t, i) + t[i + len];
                t[i + len] = (uint)c;
                t[i + len + 1] += (uint)(c >> 32);
            }

            // the result, below 2m, is in t[len..2len]: subtract m unless it is already below m, which is when the
            // subtraction goes negative and the top word is clear
            uint top = t[2 * len];
            int borrow = Nat.Sub(len, t, len, m, 0, z, 0);
            int topSet = (int)((top | (0U - top)) >> 31);
            Nat.CMov(len, borrow & (topSet - 1), t, len, z, 0);
        }
    }
}
