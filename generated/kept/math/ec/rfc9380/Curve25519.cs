using System;

using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Math.EC.Rfc9380
{
    partial class Curve25519
    {

        /// <summary>
        /// Encode a message to a point in the prime-order subgroup, using the <c>encode_to_curve</c> suite
        /// <c>curve25519_XMD:SHA-512_ELL2_NU_</c>, and output its u-coordinate.
        /// </summary>
        /// <remarks>
        /// The distribution of the result is not uniform; use
        /// <see cref="HashToCurveX25519(ReadOnlySpan{byte}, ReadOnlySpan{byte}, Span{byte})"/> where a random oracle is
        /// required.
        /// </remarks>
        /// <param name="dst">The domain separation tag, which cannot be empty.</param>
        /// <param name="m">The message.</param>
        /// <param name="u">
        /// The buffer to receive the u-coordinate (exactly <see cref="X25519.PointSize"/> bytes).
        /// </param>
        public static void EncodeToCurveX25519(ReadOnlySpan<byte> dst, ReadOnlySpan<byte> m, Span<byte> u)
        {
            if (u.Length != X25519.PointSize)
                throw new ArgumentException("invalid length", nameof(u));

            byte[] fe = HashToField.ForCurve25519(dst, m, 1);
            try
            {
                X25519.Elligator2.MapToSubgroup(fe, u);
            }
            finally
            {
                Arrays.ZeroMemory(fe);
            }
        }

        /// <summary>
        /// Hash a message to a point in the prime-order subgroup, using the <c>hash_to_curve</c> suite
        /// <c>curve25519_XMD:SHA-512_ELL2_RO_</c>, and output its u-coordinate.
        /// </summary>
        /// <param name="dst">The domain separation tag, which cannot be empty.</param>
        /// <param name="m">The message.</param>
        /// <param name="u">
        /// The buffer to receive the u-coordinate (exactly <see cref="X25519.PointSize"/> bytes).
        /// </param>
        public static void HashToCurveX25519(ReadOnlySpan<byte> dst, ReadOnlySpan<byte> m, Span<byte> u)
        {
            if (u.Length != X25519.PointSize)
                throw new ArgumentException("invalid length", nameof(u));

            byte[] fes = HashToField.ForCurve25519(dst, m, 2);
            try
            {
                X25519.Elligator2.MapSumToSubgroup(fes, u);
            }
            finally
            {
                Arrays.ZeroMemory(fes);
            }
        }
    }
}
