using System;
using System.Collections.Generic;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Modes
{
    partial class OcbBlockCipher
    {

        private int ProcessNonce(ReadOnlySpan<byte> N)
        {
            // TODO[api] Redesign to avoid this exceptional case
            // Avoid problems if ProcessNonce() was overridden before this method even existed.
            if (GetType() != typeof(OcbBlockCipher))
                return ProcessNonce(N.ToArray());

            Span<byte> nonce = stackalloc byte[16];
            N.CopyTo(nonce[^N.Length..]);
            nonce[0] = (byte)(macSize << 4);
            nonce[15 - N.Length] |= 1;

            int bottom = nonce[15] & 0x3F;
            nonce[15] &= 0xC0;

            /*
             * When used with incrementing nonces, the cipher is only applied once every 64 inits.
             */
            if (KtopInput == null || !nonce.SequenceEqual(KtopInput))
            {
                KtopInput = nonce.ToArray();

                Span<byte> Ktop = stackalloc byte[16];
                hashCipher.ProcessBlock(KtopInput, Ktop);
                Ktop.CopyTo(Stretch);
                for (int i = 0; i < 8; ++i)
                {
                    Stretch[16 + i] = (byte)(Ktop[i] ^ Ktop[i + 1]);
                }
            }

            return bottom;
        }

        /// <inheritdoc/>
        public virtual int GetBlockSize()
        {
            return BLOCK_SIZE;
        }

        /// <inheritdoc/>
        public virtual void ProcessAadBytes(ReadOnlySpan<byte> input)
        {
            for (int i = 0; i < input.Length; ++i)
            {
                hashBlock[hashBlockPos] = input[i];
                if (++hashBlockPos == hashBlock.Length)
                {
                    ProcessHashBlock();
                }
            }
        }

        /// <inheritdoc/>
        public virtual int ProcessByte(byte input, Span<byte> output)
        {
            CheckNonceUnused();

            mainBlock[mainBlockPos] = input;
            if (++mainBlockPos == mainBlock.Length)
            {
                ProcessMainBlock(output);
                return BLOCK_SIZE;
            }
            return 0;
        }

        /// <inheritdoc/>
        public virtual int ProcessBytes(ReadOnlySpan<byte> input, Span<byte> output)
        {
            CheckNonceUnused();

            int len = input.Length;
            int resultLen = 0;

            for (int i = 0; i < len; ++i)
            {
                mainBlock[mainBlockPos] = input[i];
                if (++mainBlockPos == mainBlock.Length)
                {
                    ProcessMainBlock(output[resultLen..]);
                    resultLen += BLOCK_SIZE;
                }
            }

            return resultLen;
        }

        /// <inheritdoc/>
        public virtual int DoFinal(Span<byte> output)
        {
            CheckNonceUnused();

            /*
             * Check the output length before any state changes, so that a short buffer leaves nothing output and a
             * retry gives the same result as a single call. For decryption, get the tag from the end of the message.
             */
            byte[] tag = null;
            if (forEncryption)
            {
                Check.OutputLength(output, mainBlockPos + macSize, "output buffer too short");
            }
            else
            {
                if (mainBlockPos < macSize)
                    throw new InvalidCipherTextException("data too short");

                Check.OutputLength(output, mainBlockPos - macSize, "output buffer too short");

                mainBlockPos -= macSize;
                tag = new byte[macSize];
                Array.Copy(mainBlock, mainBlockPos, tag, 0, macSize);
            }

            /*
             * HASH: Process any final partial block; compute final hash value
             */
            if (hashBlockPos > 0)
            {
                OCB_extend(hashBlock, hashBlockPos);
                UpdateHASH(L_Asterisk);
            }

            /*
             * OCB-ENCRYPT/OCB-DECRYPT: Process any final partial block
             */
            if (mainBlockPos > 0)
            {
                if (forEncryption)
                {
                    OCB_extend(mainBlock, mainBlockPos);
                    Xor(Checksum, mainBlock);
                }

                Xor(OffsetMAIN, L_Asterisk);

                byte[] Pad = new byte[16];
                hashCipher.ProcessBlock(OffsetMAIN, 0, Pad, 0);

                Xor(mainBlock, Pad);

                mainBlock.AsSpan(0, mainBlockPos).CopyTo(output);

                if (!forEncryption)
                {
                    OCB_extend(mainBlock, mainBlockPos);
                    Xor(Checksum, mainBlock);
                }
            }

            /*
             * OCB-ENCRYPT/OCB-DECRYPT: Compute raw tag
             */
            Xor(Checksum, OffsetMAIN);
            Xor(Checksum, L_Dollar);
            hashCipher.ProcessBlock(Checksum, 0, Checksum, 0);
            Xor(Checksum, Sum);

            this.macBlock = new byte[macSize];
            Array.Copy(Checksum, 0, macBlock, 0, macSize);

            /*
             * Validate or append tag and reset this cipher for the next run
             */
            int resultLen = mainBlockPos;

            if (forEncryption)
            {
                nonceUsed = true;

                // Append tag to the message
                macBlock.AsSpan(0, macSize).CopyTo(output[resultLen..]);
                resultLen += macSize;
            }
            else
            {
                // Compare the tag from the message with the calculated one
                if (!Arrays.FixedTimeEquals(macBlock, tag))
                {
                    // GetMac() must not return the expected tag: it is a valid tag for the rejected input
                    macBlock = null;
                    throw new InvalidCipherTextException("mac check in OCB failed");
                }
            }

            Reset(false);

            return resultLen;
        }

        /// <summary>Process a full block of the main message.</summary>
        /// <param name="output">The buffer to receive the output.</param>
        protected virtual void ProcessMainBlock(Span<byte> output)
        {
            Check.OutputLength(output, BLOCK_SIZE, "output buffer too short");

            /*
             * OCB-ENCRYPT/OCB-DECRYPT: Process any whole blocks
             */

            if (forEncryption)
            {
                Xor(Checksum, mainBlock);
                mainBlockPos = 0;
            }

            Xor(OffsetMAIN, GetLSub(OCB_ntz(++mainBlockCount)));

            Xor(mainBlock, OffsetMAIN);
            mainCipher.ProcessBlock(mainBlock, 0, mainBlock, 0);
            Xor(mainBlock, OffsetMAIN);

            mainBlock.AsSpan(0, BLOCK_SIZE).CopyTo(output);

            if (!forEncryption)
            {
                Xor(Checksum, mainBlock);
                Array.Copy(mainBlock, BLOCK_SIZE, mainBlock, 0, macSize);
                mainBlockPos = macSize;
            }
        }
    }
}
