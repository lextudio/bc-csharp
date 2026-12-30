using System;
using System.IO;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.Raw;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Utilities
{
    partial class BigIntegers
    {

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
    }
}
