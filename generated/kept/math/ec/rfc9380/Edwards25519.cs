using System;

using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Math.EC.Rfc9380
{
    partial class Edwards25519
    {

        /// <summary>
        /// Encode a message to a point in the prime-order subgroup, using the <c>encode_to_curve</c> suite
        /// <c>edwards25519_XMD:SHA-512_ELL2_NU_</c>.
        /// </summary>
        /// <remarks>
        /// The distribution of the result is not uniform; use
        /// <see cref="HashToCurve(ReadOnlySpan{byte}, ReadOnlySpan{byte}, Span{byte})"/> where a random oracle is
        /// required.
        /// </remarks>
        /// <param name="dst">The domain separation tag, which cannot be empty.</param>
        /// <param name="m">The message.</param>
        /// <param name="p">The buffer to receive the encoded point (exactly <see cref="PointSize"/> bytes).</param>
        public static void EncodeToCurve(ReadOnlySpan<byte> dst, ReadOnlySpan<byte> m, Span<byte> p)
        {
            if (p.Length != PointSize)
                throw new ArgumentException("invalid length", nameof(p));

            byte[] fe = HashToField.ForCurve25519(dst, m, 1);
            try
            {
                Ed25519.Elligator2.MapToSubgroup(fe, p);
            }
            finally
            {
                Arrays.ZeroMemory(fe);
            }
        }

        /// <summary>
        /// Hash a message to a point in the prime-order subgroup, using the <c>hash_to_curve</c> suite
        /// <c>edwards25519_XMD:SHA-512_ELL2_RO_</c>.
        /// </summary>
        /// <param name="dst">The domain separation tag, which cannot be empty.</param>
        /// <param name="m">The message.</param>
        /// <param name="p">The buffer to receive the encoded point (exactly <see cref="PointSize"/> bytes).</param>
        public static void HashToCurve(ReadOnlySpan<byte> dst, ReadOnlySpan<byte> m, Span<byte> p)
        {
            if (p.Length != PointSize)
                throw new ArgumentException("invalid length", nameof(p));

            byte[] fes = HashToField.ForCurve25519(dst, m, 2);
            try
            {
                Ed25519.Elligator2.MapSumToSubgroup(fes, p);
            }
            finally
            {
                Arrays.ZeroMemory(fes);
            }
        }
    }
}
