using System;

namespace Org.BouncyCastle.Tls.Crypto
{
    partial class TlsNullNullCipher
    {

        /// <inheritdoc/>
        public int GetCiphertextEncodeLimit(int plaintextLength, int plaintextLimit)
        {
            return plaintextLength;
        }

        /// <inheritdoc/>
        public int GetPlaintextLimit(int ciphertextLimit)
        {
            return ciphertextLimit;
        }

        /// <inheritdoc/>
        public TlsEncodeResult EncodePlaintext(long seqNo, short contentType, ProtocolVersion recordVersion,
            int headerAllocation, ReadOnlySpan<byte> plaintext)
        {
            byte[] result = new byte[headerAllocation + plaintext.Length];
            plaintext.CopyTo(result.AsSpan(headerAllocation));
            return new TlsEncodeResult(result, 0, result.Length, contentType);
        }

        /// <inheritdoc/>
        public bool UsesOpaqueRecordType
        {
            get { return false; }
        }
    }
}
