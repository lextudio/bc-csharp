using System;
using System.Diagnostics;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Math.EC.Rfc9380
{
    using F25519 = Rfc7748.X25519Field;
    using F448 = Rfc7748.X448Field;
    partial class HashToField
    {

        /// <summary>
        /// Hash a message to elements of GF(2^255 - 19), as for the curve25519 and edwards25519 suites
        /// (<c>expand_message_xmd</c> with SHA-512, L == 48).
        /// </summary>
        /// <param name="dst">The domain separation tag, which cannot be empty.</param>
        /// <param name="m">The message.</param>
        /// <param name="count">The number of field elements.</param>
        /// <returns>
        /// The field elements, one after the other, each fully reduced and encoded as 32 bytes (little-endian).
        /// </returns>
        internal static byte[] ForCurve25519(ReadOnlySpan<byte> dst, ReadOnlySpan<byte> m, int count)
        {
            IDigest d = CreateDigest();
            byte[] dstPrime = CreateDstPrime(d, dst, DigestSize);

            d.BlockUpdate(ZPad);
            d.BlockUpdate(m);

            byte[] uniformBytes = ExpandMessageXmd(d, dstPrime, count * L25519);
            try
            {
                return Reduce25519(uniformBytes, count);
            }
            finally
            {
                Arrays.ZeroMemory(uniformBytes);
            }
        }

        /// <summary>
        /// Hash a message to elements of GF(2^448 - 2^224 - 1), as for the curve448 and edwards448 suites
        /// (<c>expand_message_xof</c> with SHAKE256, L == 84).
        /// </summary>
        /// <param name="dst">The domain separation tag, which cannot be empty.</param>
        /// <param name="m">The message.</param>
        /// <param name="count">The number of field elements.</param>
        /// <returns>
        /// The field elements, one after the other, each fully reduced and encoded as 56 bytes (little-endian).
        /// </returns>
        internal static byte[] ForCurve448(ReadOnlySpan<byte> dst, ReadOnlySpan<byte> m, int count)
        {
            IXof d = new ShakeDigest(256);
            byte[] dstPrime = CreateDstPrime(d, dst, HashedDstSize448);

            d.BlockUpdate(m);

            byte[] uniformBytes = ExpandMessageXof(d, dstPrime, count * L448);
            try
            {
                return Reduce448(uniformBytes, count);
            }
            finally
            {
                Arrays.ZeroMemory(uniformBytes);
            }
        }

        private static byte[] CreateDstPrime(IDigest d, ReadOnlySpan<byte> dst, int hashedDstSize)
        {
            int dstLen = dst.Length;
            if (dstLen < 1)
                throw new ArgumentException("cannot be empty", nameof(dst));

            byte[] dstPrime;
            if (dstLen > 255)
            {
                dstLen = hashedDstSize;
                dstPrime = new byte[dstLen + 1];

                d.BlockUpdate(OversizeDstPrefix);
                d.BlockUpdate(dst);

                if (d is IXof xof)
                {
                    xof.OutputFinal(dstPrime.AsSpan(0, dstLen));
                }
                else
                {
                    d.DoFinal(dstPrime);
                }
            }
            else
            {
                dstPrime = new byte[dstLen + 1];
                dst.CopyTo(dstPrime);
            }

            dstPrime[dstLen] = (byte)dstLen;
            return dstPrime;
        }
    }
}
