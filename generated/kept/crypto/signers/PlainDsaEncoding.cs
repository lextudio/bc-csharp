using System;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial class PlainDsaEncoding
    {

        /// <inheritdoc/>
        public virtual int Encode(BigInteger n, BigInteger r, BigInteger s, Span<byte> output)
        {
            int valueLength = BigIntegers.GetUnsignedByteLength(n);
            int resultLength = valueLength * 2;
            EncodeValue(n, r, output[..valueLength]);
            EncodeValue(n, s, output[valueLength..resultLength]);
            return resultLength;
        }

        /// <inheritdoc/>
        public virtual int GetMaxEncodingSize(BigInteger n)
        {
            return BigIntegers.GetUnsignedByteLength(n) * 2;
        }

        /// <summary>Encode a value as a fixed-size, unsigned big-endian encoding, left padded with zeros.</summary>
        /// <param name="n">The upper bound (exclusive) for the value.</param>
        /// <param name="x">The value to encode.</param>
        /// <param name="buffer">The buffer to write to.</param>
        protected virtual void EncodeValue(BigInteger n, BigInteger x, Span<byte> buffer)
        {
            byte[] bs = CheckValue(n, x).ToByteArrayUnsigned();
            int bsOff = System.Math.Max(0, bs.Length - buffer.Length);
            int bsLen = bs.Length - bsOff;

            int pos = buffer.Length - bsLen;
            buffer[..pos].Fill(0x00);
            bs.AsSpan(bsOff, bsLen).CopyTo(buffer[pos..]);
        }
    }
}
