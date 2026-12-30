using System;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial class StandardDsaEncoding
    {

        /// <inheritdoc/>
        public virtual int Encode(BigInteger n, BigInteger r, BigInteger s, Span<byte> output)
        {
            byte[] encoding = Encode(n, r, s);
            encoding.CopyTo(output);
            return encoding.Length;
        }

        /// <inheritdoc/>
        public virtual int GetMaxEncodingSize(BigInteger n)
        {
            return DerSequence.GetEncodingLength(DerInteger.GetEncodingLength(n) * 2);
        }
    }
}
