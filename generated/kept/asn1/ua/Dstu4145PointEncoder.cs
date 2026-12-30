using System;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;

namespace Org.BouncyCastle.Asn1.UA
{
    partial class Dstu4145PointEncoder
    {

        /// <summary>Decode a point that was encoded in the compressed form defined by DSTU 4145.</summary>
        /// <param name="curve">The curve.</param>
        /// <param name="bytes">The encoding.</param>
        /// <param name="bigEndian">Whether the encoding is big-endian (otherwise little-endian).</param>
        /// <returns>The point.</returns>
        public static ECPoint DecodePoint(ECCurve curve, byte[] bytes, bool bigEndian)
        {
            if (curve == null)
                throw new ArgumentNullException(nameof(curve));
            if (!(curve is AbstractF2mCurve f2mCurve))
                throw new ArgumentException("DSTU 4145 requires a curve over a binary field", nameof(curve));
            if (bytes == null)
                throw new ArgumentNullException(nameof(bytes));
            if (bytes.Length != curve.FieldElementEncodingLength)
                throw new ArgumentException("invalid length for DSTU 4145 point encoding", nameof(bytes));

            return f2mCurve.DecodeDstu4145Point(new BigInteger(1, bytes, bigEndian));
        }
    }
}
