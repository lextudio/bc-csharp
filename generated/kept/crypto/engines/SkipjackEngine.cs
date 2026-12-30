using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class SkipjackEngine
    {

        /// <inheritdoc/>
        public int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (key1 == null)
                throw new InvalidOperationException("SKIPJACK engine not initialised");

            Check.DataLength(input, BLOCK_SIZE, "input buffer too short");
            Check.OutputLength(output, BLOCK_SIZE, "output buffer too short");

            if (encrypting)
            {
                EncryptBlock(input, output);
            }
            else
            {
                DecryptBlock(input, output);
            }

            return BLOCK_SIZE;
        }

        private int EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            int w1 = (input[0] << 8) + (input[1] & 0xff);
            int w2 = (input[2] << 8) + (input[3] & 0xff);
            int w3 = (input[4] << 8) + (input[5] & 0xff);
            int w4 = (input[6] << 8) + (input[7] & 0xff);

            int k = 0;

            for (int t = 0; t < 2; t++)
            {
                for (int i = 0; i < 8; i++)
                {
                    int tmp = w4;
                    w4 = w3;
                    w3 = w2;
                    w2 = G(k, w1);
                    w1 = w2 ^ tmp ^ (k + 1);
                    k++;
                }

                for (int i = 0; i < 8; i++)
                {
                    int tmp = w4;
                    w4 = w3;
                    w3 = w1 ^ w2 ^ (k + 1);
                    w2 = G(k, w1);
                    w1 = tmp;
                    k++;
                }
            }

            output[0] = (byte)((w1 >> 8));
            output[1] = (byte)(w1);
            output[2] = (byte)((w2 >> 8));
            output[3] = (byte)(w2);
            output[4] = (byte)((w3 >> 8));
            output[5] = (byte)(w3);
            output[6] = (byte)((w4 >> 8));
            output[7] = (byte)(w4);

            return BLOCK_SIZE;
        }

        private int DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            int w2 = (input[0] << 8) + (input[1] & 0xff);
            int w1 = (input[2] << 8) + (input[3] & 0xff);
            int w4 = (input[4] << 8) + (input[5] & 0xff);
            int w3 = (input[6] << 8) + (input[7] & 0xff);

            int k = 31;

            for (int t = 0; t < 2; t++)
            {
                for (int i = 0; i < 8; i++)
                {
                    int tmp = w4;
                    w4 = w3;
                    w3 = w2;
                    w2 = H(k, w1);
                    w1 = w2 ^ tmp ^ (k + 1);
                    k--;
                }

                for (int i = 0; i < 8; i++)
                {
                    int tmp = w4;
                    w4 = w3;
                    w3 = w1 ^ w2 ^ (k + 1);
                    w2 = H(k, w1);
                    w1 = tmp;
                    k--;
                }
            }

            output[0] = (byte)((w2 >> 8));
            output[1] = (byte)(w2);
            output[2] = (byte)((w1 >> 8));
            output[3] = (byte)(w1);
            output[4] = (byte)((w4 >> 8));
            output[5] = (byte)(w4);
            output[6] = (byte)((w3 >> 8));
            output[7] = (byte)(w3);

            return BLOCK_SIZE;
        }
    }
}
