using System;
using System.IO;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Tls.Crypto.Impl
{
    partial class Tls13NullCipher
    {

        /// <inheritdoc/>
        public int GetCiphertextEncodeLimit(int plaintextLength, int plaintextLimit) =>
            System.Math.Min(plaintextLength, plaintextLimit) + 1 + writeHMAC.MacLength;

        /// <inheritdoc/>
        // TODO[api] Remove
        public int GetPlaintextLimit(int ciphertextLimit) => GetPlaintextEncodeLimit(ciphertextLimit);

        /// <inheritdoc/>
        public TlsEncodeResult EncodePlaintext(long seqNo, short contentType, ProtocolVersion recordVersion,
            int headerAllocation, ReadOnlySpan<byte> plaintext)
        {
            int macLength = writeHMAC.MacLength;

            // TODO Possibly redundant if we reset after any failures (i.e. DTLS)
            writeHMAC.Reset();

            byte[] nonce = CreateRecordNonce(writeNonce, seqNo);
            writeHMAC.Update(nonce);

            // TODO[tls13, cid] If we support adding padding to (D)TLSInnerPlaintext, this will need review
            int innerPlaintextLength = plaintext.Length + 1;
            int ciphertextLength = innerPlaintextLength + macLength;
            byte[] output = new byte[headerAllocation + ciphertextLength];

            short recordType = ContentType.application_data;

            byte[] additionalData = GetAdditionalData(seqNo, recordType, recordVersion, ciphertextLength);

            try
            {
                plaintext.CopyTo(output.AsSpan(headerAllocation));
                output[headerAllocation + plaintext.Length] = (byte)contentType;

                writeHMAC.Update(additionalData);
                writeHMAC.Update(output.AsSpan(headerAllocation, innerPlaintextLength));
                writeHMAC.CalculateMac(output, headerAllocation + innerPlaintextLength);
            }
            catch (IOException)
            {
                throw;
            }
            catch (Exception e)
            {
                throw new TlsFatalAlert(AlertDescription.internal_error, e);
            }

            return new TlsEncodeResult(output, 0, output.Length, recordType);
        }

        /// <inheritdoc/>
        public bool UsesOpaqueRecordType => true;

        private static TlsSecret HkdfExpandLabel(TlsSecret secret, int cryptoHashAlgorithm, string label, int length) =>
            TlsCryptoUtilities.HkdfExpandLabel(secret, cryptoHashAlgorithm, label, TlsUtilities.EmptyBytes, length);
    }
}
