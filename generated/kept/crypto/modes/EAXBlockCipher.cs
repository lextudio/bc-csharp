using System;

using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Modes
{
    partial class EaxBlockCipher
    {
        private enum Tag : byte { N, H, C };

        /// <inheritdoc/>
        public virtual void ProcessAadBytes(ReadOnlySpan<byte> input)
        {
            if (cipherInitialized)
                throw new InvalidOperationException("AAD data cannot be added after encryption/decryption processing has begun.");

            mac.BlockUpdate(input);
        }

        /// <inheritdoc/>
        public virtual int ProcessByte(byte input, Span<byte> output)
        {
            CheckNonceUnused();
            InitCipher();

            return Process(input, output);
        }

        /// <inheritdoc/>
        public virtual int ProcessBytes(ReadOnlySpan<byte> input, Span<byte> output)
        {
            CheckNonceUnused();
            InitCipher();

            int len = input.Length;
            int resultLen = 0;

            for (int i = 0; i != len; i++)
            {
                resultLen += Process(input[i], output[resultLen..]);
            }

            return resultLen;
        }

        /// <inheritdoc/>
        public virtual int DoFinal(Span<byte> output)
        {
            CheckNonceUnused();
            InitCipher();

            int extra = bufOff;
            int tmpLength = bufBlock.Length;

            Span<byte> tmp = tmpLength <= 128
                ? stackalloc byte[tmpLength]
                : new byte[tmpLength];

            // bufOff is cleared only once the output length has been checked, so that a short buffer leaves the
            // buffered input in place and a retry gives the same result as a single call
            if (forEncryption)
            {
                Check.OutputLength(output, extra + macSize, "output buffer too short");
                bufOff = 0;

                nonceUsed = true;

                cipher.ProcessBlock(bufBlock, tmp);

                tmp[..extra].CopyTo(output);

                mac.BlockUpdate(tmp[..extra]);

                CalculateMac();

                macBlock.AsSpan(0, macSize).CopyTo(output[extra..]);

                Reset(false);

                return extra + macSize;
            }
            else
            {
                if (extra < macSize)
                    throw new InvalidCipherTextException("data too short");

                Check.OutputLength(output, extra - macSize, "output buffer too short");
                bufOff = 0;

                if (extra > macSize)
                {
                    mac.BlockUpdate(bufBlock.AsSpan(0, extra - macSize));

                    cipher.ProcessBlock(bufBlock, tmp);

                    tmp[..(extra - macSize)].CopyTo(output);
                }

                CalculateMac();

                if (!VerifyMac(bufBlock, extra - macSize))
                {
                    // GetMac() must not return the expected tag: it is a valid tag for the rejected input
                    Array.Clear(macBlock, 0, macBlock.Length);
                    throw new InvalidCipherTextException("mac check in EAX failed");
                }

                Reset(false);

                return extra - macSize;
            }
        }

        private int Process(byte b, Span<byte> output)
        {
            bufBlock[bufOff++] = b;

            if (bufOff == bufBlock.Length)
            {
                Check.OutputLength(output, blockSize, "output buffer too short");

                // TODO Could move the ProcessByte(s) calls to here
                //InitCipher();

                int size;

                if (forEncryption)
                {
                    size = cipher.ProcessBlock(bufBlock, output);

                    mac.BlockUpdate(output[..blockSize]);
                }
                else
                {
                    mac.BlockUpdate(bufBlock.AsSpan(0, blockSize));

                    size = cipher.ProcessBlock(bufBlock, output);
                }

                bufOff = 0;
                if (!forEncryption)
                {
                    Array.Copy(bufBlock, blockSize, bufBlock, 0, macSize);
                    bufOff = macSize;
                }

                return size;
            }

            return 0;
        }
    }
}
