using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class MD2Digest
: IDigest
    {
        private const int DigestLength = 16;
        private const int BYTE_LENGTH = 16;

        /// <inheritdoc/>
        public int DoFinal(Span<byte> output)
        {
            // add padding
            byte paddingByte = (byte)(M.Length - mOff);
            for (int i = mOff; i < M.Length; i++)
            {
                M[i] = paddingByte;
            }
            //do final check sum
            ProcessChecksum(M);
            // do final block process
            ProcessBlock(M);

            ProcessBlock(C);

            X.AsSpan(xOff, 16).CopyTo(output);

            Reset();

            return DigestLength;
        }

        /// <inheritdoc/>
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            //
            // fill the current word
            //
            while ((mOff != 0) && (input.Length > 0))
            {
                Update(input[0]);
                input = input[1..];
            }

            //
            // process whole words.
            //
            while (input.Length >= 16)
            {
                input[..16].CopyTo(M);
                ProcessChecksum(M);
                ProcessBlock(M);
                input = input[16..];
            }

            //
            // load in the remainder.
            //
            while (input.Length > 0)
            {
                Update(input[0]);
                input = input[1..];
            }
        }

        internal void ProcessChecksum(byte[] m)
        {
            int L = C[15];
            for (int i=0;i<16;i++)
            {
                C[i] ^= S[(m[i] ^ L) & 0xff];
                L = C[i];
            }
        }

    }

}
