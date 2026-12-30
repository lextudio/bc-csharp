using System;
using System.IO;

using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Modes
{
    partial class CcmBlockCipher
: IAeadBlockCipher
    {
        private static readonly int BlockSize = 16;

        /// <inheritdoc/>
        public virtual int GetBlockSize()
        {
            return cipher.GetBlockSize();
        }

        /// <inheritdoc/>
        public virtual void ProcessAadBytes(ReadOnlySpan<byte> input)
        {
            // TODO: Process AAD online
            associatedText.Write(input);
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

        /// <summary>Process a whole packet in one go.</summary>
        /// <param name="input">The packet to process.</param>
        /// <param name="output">The buffer to receive the processed packet.</param>
        /// <returns>The number of bytes written.</returns>
        public virtual int ProcessPacket(ReadOnlySpan<byte> input, Span<byte> output)
        {
            int inLen = input.Length;

            // TODO: handle null keyParam (e.g. via RepeatedKeySpec)
            // Need to keep the CTR and CBC Mac parts around and reset
            if (keyParam == null)
                throw new InvalidOperationException("CCM cipher unitialized.");
            if (forEncryption && nonceUsed)
                throw new InvalidOperationException("CCM cipher cannot be reused for encryption");

            int n = nonce.Length;
            int q = 15 - n;
            if (q < 4)
            {
                int limitLen = 1 << (8 * q);

                // no input length adjustment for encryption
                int inputAdjustment = 0;

                if (!forEncryption)
                {
                    // input includes 16 additional bytes: CCM flags and n+q values.
                    inputAdjustment = 1 /* flags */ + 15 /* n + q */;
                }

                if (inLen - inputAdjustment >= limitLen)
                    throw new InvalidOperationException("CCM packet too large for choice of q.");
            }

            byte[] iv = new byte[BlockSize];
            iv[0] = (byte)((q - 1) & 0x7);
            nonce.CopyTo(iv, 1);

            var ctrCipher = new SicBlockCipher(cipher);
            ctrCipher.Init(forEncryption, new ParametersWithIV(keyParam, iv));

            int outputLen;
            int index = 0;
            Span<byte> block = stackalloc byte[BlockSize];

            if (forEncryption)
            {
                outputLen = inLen + macSize;
                Check.OutputLength(output, outputLen, "output buffer too short");

                nonceUsed = true;

                CalculateMac(input, macBlock);

                byte[] encMac = new byte[BlockSize];
                ctrCipher.ProcessBlock(macBlock, encMac);   // S0

                while (index < (inLen - BlockSize))                 // S1...
                {
                    ctrCipher.ProcessBlock(input[index..], output[index..]);
                    index += BlockSize;
                }

                input[index..].CopyTo(block);

                ctrCipher.ProcessBlock(block, block);

                block[..(inLen - index)].CopyTo(output[index..]);

                encMac.AsSpan(0, macSize).CopyTo(output[inLen..]);
            }
            else
            {
                if (inLen < macSize)
                    throw new InvalidCipherTextException("data too short");

                outputLen = inLen - macSize;
                Check.OutputLength(output, outputLen, "output buffer too short");

                input[outputLen..].CopyTo(macBlock);

                ctrCipher.ProcessBlock(macBlock, macBlock);

                for (int i = macSize; i != macBlock.Length; i++)
                {
                    macBlock[i] = 0;
                }

                // Decrypt into a private buffer and verify the MAC before writing any plaintext to the
                // caller's output: on a tag-check failure the caller's buffer must not be left holding
                // unverified CTR plaintext (NIST SP 800-38C 6.2 returns FAIL without revealing P.
                // CCM is non-streaming, so the whole payload is buffered here regardless.
                Span<byte> plain = new byte[outputLen];
                try
                {
                    while (index < (outputLen - BlockSize))
                    {
                        ctrCipher.ProcessBlock(input[index..], plain[index..]);
                        index += BlockSize;
                    }

                    input[index..outputLen].CopyTo(block);

                    ctrCipher.ProcessBlock(block, block);

                    block[..(outputLen - index)].CopyTo(plain[index..]);

                    Span<byte> calculatedMacBlock = stackalloc byte[BlockSize];

                    CalculateMac(plain, calculatedMacBlock);

                    if (!Arrays.FixedTimeEquals(macBlock, calculatedMacBlock))
                    {
                        Arrays.ZeroMemory(macBlock);
                        throw new InvalidCipherTextException("mac check in CCM failed");
                    }

                    plain.CopyTo(output);
                }
                finally
                {
                    Arrays.ZeroMemory(plain);
                }
            }

            return outputLen;
        }

        private int CalculateMac(ReadOnlySpan<byte> data, Span<byte> macBlock)
        {
            var cMac = new CbcBlockCipherMac(cipher, macSize * 8);
            cMac.Init(keyParam);

            //
            // build b0
            //
            byte[] b0 = new byte[16];

            if (HasAssociatedText())
            {
                b0[0] |= 0x40;
            }

            b0[0] |= (byte)((((cMac.GetMacSize() - 2) / 2) & 0x7) << 3);

            b0[0] |= (byte)(((15 - nonce.Length) - 1) & 0x7);

            Array.Copy(nonce, 0, b0, 1, nonce.Length);

            int q = data.Length;
            int count = 1;
            while (q > 0)
            {
                b0[b0.Length - count] = (byte)(q & 0xff);
                q >>= 8;
                count++;
            }

            cMac.BlockUpdate(b0, 0, b0.Length);

            //
            // process associated text
            //
            if (HasAssociatedText())
            {
                int extra;

                int textLength = GetAssociatedTextLength();
                if (textLength < ((1 << 16) - (1 << 8)))
                {
                    cMac.Update((byte)(textLength >> 8));
                    cMac.Update((byte)textLength);

                    extra = 2;
                }
                else // can't go any higher than 2^32
                {
                    cMac.Update((byte)0xff);
                    cMac.Update((byte)0xfe);
                    cMac.Update((byte)(textLength >> 24));
                    cMac.Update((byte)(textLength >> 16));
                    cMac.Update((byte)(textLength >> 8));
                    cMac.Update((byte)textLength);

                    extra = 6;
                }

                if (initialAssociatedText != null)
                {
                    cMac.BlockUpdate(initialAssociatedText, 0, initialAssociatedText.Length);
                }
                if (associatedText.Length > 0)
                {
                    byte[] input = associatedText.GetBuffer();
                    int len = Convert.ToInt32(associatedText.Length);

                    cMac.BlockUpdate(input, 0, len);
                }

                extra = (extra + textLength) % 16;
                if (extra != 0)
                {
                    for (int i = extra; i < 16; ++i)
                    {
                        cMac.Update((byte)0x00);
                    }
                }
            }

            //
            // add the text
            //
            cMac.BlockUpdate(data);

            return cMac.DoFinal(macBlock);
        }
    }
}
