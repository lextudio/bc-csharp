using System;
using System.IO;
using System.Text;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Modes
{
    partial class KCcmBlockCipher
    {

        private static readonly int MAX_MAC_BIT_LENGTH = 512;
        private static readonly int MIN_MAC_BIT_LENGTH = 64;

        /// <inheritdoc/>
        public virtual int GetBlockSize() => engine.GetBlockSize();

        /// <inheritdoc/>
        public virtual void ProcessAadBytes(ReadOnlySpan<byte> input)
        {
            associatedText.Write(input);
        }

        private void ProcessAssociatedText()
        {
            int aadLen = associatedText.Size();

            bool hasAssocText = aadLen > 0;

            if (hasAssocText && aadLen % engine.GetBlockSize() != 0)
                throw new ArgumentException("padding not supported");

            // The G1 block binds the nonce, data length and MAC-size flag into the MAC and must be
            // processed unconditionally. DSTU 7624 carries the associated-data-present indicator as a flag
            // bit inside G1, so it is not a gate on computing G1: skipping G1 when no AAD is present leaves
            // the MAC independent of the nonce and enables cross-nonce forgery.
            Array.Copy(nonce, 0, G1, 0, nonce.Length - Nb_ - 1);

            int dataLen = data.Size() - (forEncryption ? 0 : macSize);
            Pack.UInt32_To_LE((uint)dataLen, buffer, 0); // for G1

            Array.Copy(buffer, 0, G1, nonce.Length - Nb_ - 1, BYTES_IN_INT);

            G1[G1.Length - 1] = GetFlag(hasAssocText, macSize);

            engine.ProcessBlock(G1, 0, macBlock, 0);

            if (!hasAssocText)
                return;

            Pack.UInt32_To_LE((uint)aadLen, buffer, 0); // for G2

            byte[] aad = associatedText.GetBuffer();

            if (aadLen <= engine.GetBlockSize() - Nb_)
            {
                for (int byteIndex = 0; byteIndex < aadLen; byteIndex++)
                {
                    buffer[byteIndex + Nb_] ^= aad[byteIndex];
                }

                for (int byteIndex = 0; byteIndex < engine.GetBlockSize(); byteIndex++)
                {
                    macBlock[byteIndex] ^= buffer[byteIndex];
                }

                engine.ProcessBlock(macBlock, 0, macBlock, 0);

                return;
            }

            for (int byteIndex = 0; byteIndex < engine.GetBlockSize(); byteIndex++)
            {
                macBlock[byteIndex] ^= buffer[byteIndex];
            }

            engine.ProcessBlock(macBlock, 0, macBlock, 0);

            int assocOff = 0;
            int authLen = aadLen;
            while (authLen != 0)
            {
                for (int byteIndex = 0; byteIndex < engine.GetBlockSize(); byteIndex++)
                {
                    macBlock[byteIndex] ^= aad[byteIndex + assocOff];
                }

                engine.ProcessBlock(macBlock, 0, macBlock, 0);

                assocOff += engine.GetBlockSize();
                authLen -= engine.GetBlockSize();
            }
        }

        /// <inheritdoc/>
        public virtual int ProcessByte(byte input, Span<byte> output)
        {
            data.WriteByte(input);

            return 0;
        }

        /// <inheritdoc/>
        public virtual int ProcessBytes(ReadOnlySpan<byte> input, Span<byte> output)
        {
            data.Write(input);

            return 0;
        }

        private void CalculateMac(ReadOnlySpan<byte> authText)
        {
            int blockSize = engine.GetBlockSize();

            while (!authText.IsEmpty)
            {
                for (int byteIndex = 0; byteIndex < blockSize; byteIndex++)
                {
                    macBlock[byteIndex] ^= authText[byteIndex];
                }

                engine.ProcessBlock(macBlock, macBlock);

                authText = authText[blockSize..];
            }
        }

        private void ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            AdvanceGamma();

            engine.ProcessBlock(s, buffer);

            int blockSize = engine.GetBlockSize();
            for (int byteIndex = 0; byteIndex < blockSize; byteIndex++)
            {
                output[byteIndex] = (byte)(buffer[byteIndex] ^ input[byteIndex]);
            }
        }

        /// <inheritdoc/>
        public virtual int DoFinal(Span<byte> output)
        {
            byte[] buf = data.GetBuffer();
            int bufLen = data.Size();

            int len = ProcessPacket(buf.AsSpan(0, bufLen), output);

            Reset();

            return len;
        }
    }
}
