using System;
using System.IO;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg
{
    partial class MPInteger
    {

        internal static void Encode(BcpgOutputStream bcpgOut, BigInteger n)
        {
            StreamUtilities.WriteUInt16BE(bcpgOut, (ushort)n.BitLength);
            BigIntegers.WriteUnsignedByteArray(bcpgOut, n);
        }

        internal static BigInteger ToMpiBigInteger(ECPoint point)
        {
            int encodedLength = point.GetEncodedLength(false);
            Span<byte> encoding = encodedLength <= 512
                ? stackalloc byte[encodedLength]
                : new byte[encodedLength];
            point.EncodeTo(compressed: false, encoding);
            return new BigInteger(1, encoding);
        }

        private static BigInteger ReadMpi(BcpgInputStream bcpgIn, bool validateLength)
        {
            int bitLength = StreamUtilities.RequireUInt16BE(bcpgIn);
            int byteLength = (bitLength + 7) / 8;

            Span<byte> bytes = byteLength <= 512
                ? stackalloc byte[byteLength]
                : new byte[byteLength];

            bcpgIn.ReadFully(bytes);
            BigInteger n = new BigInteger(1, bytes);

            if (validateLength && n.BitLength != bitLength)
                throw new IOException("malformed MPI");

            return n;
        }
    }
}
