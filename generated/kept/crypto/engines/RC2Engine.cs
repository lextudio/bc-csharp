using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class RC2Engine
    {

        /// <inheritdoc/>
        public virtual int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (workingKey == null)
                throw new InvalidOperationException("RC2 engine not initialised");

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

        private void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            int x76, x54, x32, x10;

            x76 = ((input[7] & 0xff) << 8) + (input[6] & 0xff);
            x54 = ((input[5] & 0xff) << 8) + (input[4] & 0xff);
            x32 = ((input[3] & 0xff) << 8) + (input[2] & 0xff);
            x10 = ((input[1] & 0xff) << 8) + (input[0] & 0xff);

            for (int i = 0; i <= 16; i += 4)
            {
                x10 = RotateWordLeft(x10 + (x32 & ~x76) + (x54 & x76) + workingKey[i], 1);
                x32 = RotateWordLeft(x32 + (x54 & ~x10) + (x76 & x10) + workingKey[i + 1], 2);
                x54 = RotateWordLeft(x54 + (x76 & ~x32) + (x10 & x32) + workingKey[i + 2], 3);
                x76 = RotateWordLeft(x76 + (x10 & ~x54) + (x32 & x54) + workingKey[i + 3], 5);
            }

            x10 += workingKey[x76 & 63];
            x32 += workingKey[x10 & 63];
            x54 += workingKey[x32 & 63];
            x76 += workingKey[x54 & 63];

            for (int i = 20; i <= 40; i += 4)
            {
                x10 = RotateWordLeft(x10 + (x32 & ~x76) + (x54 & x76) + workingKey[i], 1);
                x32 = RotateWordLeft(x32 + (x54 & ~x10) + (x76 & x10) + workingKey[i + 1], 2);
                x54 = RotateWordLeft(x54 + (x76 & ~x32) + (x10 & x32) + workingKey[i + 2], 3);
                x76 = RotateWordLeft(x76 + (x10 & ~x54) + (x32 & x54) + workingKey[i + 3], 5);
            }

            x10 += workingKey[x76 & 63];
            x32 += workingKey[x10 & 63];
            x54 += workingKey[x32 & 63];
            x76 += workingKey[x54 & 63];

            for (int i = 44; i < 64; i += 4)
            {
                x10 = RotateWordLeft(x10 + (x32 & ~x76) + (x54 & x76) + workingKey[i], 1);
                x32 = RotateWordLeft(x32 + (x54 & ~x10) + (x76 & x10) + workingKey[i + 1], 2);
                x54 = RotateWordLeft(x54 + (x76 & ~x32) + (x10 & x32) + workingKey[i + 2], 3);
                x76 = RotateWordLeft(x76 + (x10 & ~x54) + (x32 & x54) + workingKey[i + 3], 5);
            }

            output[0] = (byte)x10;
            output[1] = (byte)(x10 >> 8);
            output[2] = (byte)x32;
            output[3] = (byte)(x32 >> 8);
            output[4] = (byte)x54;
            output[5] = (byte)(x54 >> 8);
            output[6] = (byte)x76;
            output[7] = (byte)(x76 >> 8);
        }

        private void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            int x76, x54, x32, x10;

            x76 = ((input[7] & 0xff) << 8) + (input[6] & 0xff);
            x54 = ((input[5] & 0xff) << 8) + (input[4] & 0xff);
            x32 = ((input[3] & 0xff) << 8) + (input[2] & 0xff);
            x10 = ((input[1] & 0xff) << 8) + (input[0] & 0xff);

            for (int i = 60; i >= 44; i -= 4)
            {
                x76 = RotateWordLeft(x76, 11) - ((x10 & ~x54) + (x32 & x54) + workingKey[i + 3]);
                x54 = RotateWordLeft(x54, 13) - ((x76 & ~x32) + (x10 & x32) + workingKey[i + 2]);
                x32 = RotateWordLeft(x32, 14) - ((x54 & ~x10) + (x76 & x10) + workingKey[i + 1]);
                x10 = RotateWordLeft(x10, 15) - ((x32 & ~x76) + (x54 & x76) + workingKey[i]);
            }

            x76 -= workingKey[x54 & 63];
            x54 -= workingKey[x32 & 63];
            x32 -= workingKey[x10 & 63];
            x10 -= workingKey[x76 & 63];

            for (int i = 40; i >= 20; i -= 4)
            {
                x76 = RotateWordLeft(x76, 11) - ((x10 & ~x54) + (x32 & x54) + workingKey[i + 3]);
                x54 = RotateWordLeft(x54, 13) - ((x76 & ~x32) + (x10 & x32) + workingKey[i + 2]);
                x32 = RotateWordLeft(x32, 14) - ((x54 & ~x10) + (x76 & x10) + workingKey[i + 1]);
                x10 = RotateWordLeft(x10, 15) - ((x32 & ~x76) + (x54 & x76) + workingKey[i]);
            }

            x76 -= workingKey[x54 & 63];
            x54 -= workingKey[x32 & 63];
            x32 -= workingKey[x10 & 63];
            x10 -= workingKey[x76 & 63];

            for (int i = 16; i >= 0; i -= 4)
            {
                x76 = RotateWordLeft(x76, 11) - ((x10 & ~x54) + (x32 & x54) + workingKey[i + 3]);
                x54 = RotateWordLeft(x54, 13) - ((x76 & ~x32) + (x10 & x32) + workingKey[i + 2]);
                x32 = RotateWordLeft(x32, 14) - ((x54 & ~x10) + (x76 & x10) + workingKey[i + 1]);
                x10 = RotateWordLeft(x10, 15) - ((x32 & ~x76) + (x54 & x76) + workingKey[i]);
            }

            output[0] = (byte)x10;
            output[1] = (byte)(x10 >> 8);
            output[2] = (byte)x32;
            output[3] = (byte)(x32 >> 8);
            output[4] = (byte)x54;
            output[5] = (byte)(x54 >> 8);
            output[6] = (byte)x76;
            output[7] = (byte)(x76 >> 8);
        }
    }
}
