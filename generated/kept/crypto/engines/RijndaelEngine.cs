using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class RijndaelEngine
    {

        /// <inheritdoc/>
        public virtual int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (workingKey == null)
                throw new InvalidOperationException("Rijndael engine not initialised");

            Check.DataLength(input, (BC / 2), "input buffer too short");
            Check.OutputLength(output, (BC / 2), "output buffer too short");

            UnPackBlock(input);

            if (forEncryption)
            {
                EncryptBlock(workingKey);
            }
            else
            {
                DecryptBlock(workingKey);
            }

            PackBlock(output);

            return BC / 2;
        }

        private void UnPackBlock(ReadOnlySpan<byte> input)
        {
            int index = 0;

            A0 = (long)(input[index++] & 0xff);
            A1 = (long)(input[index++] & 0xff);
            A2 = (long)(input[index++] & 0xff);
            A3 = (long)(input[index++] & 0xff);

            for (int j = 8; j != BC; j += 8)
            {
                A0 |= (long)(input[index++] & 0xff) << j;
                A1 |= (long)(input[index++] & 0xff) << j;
                A2 |= (long)(input[index++] & 0xff) << j;
                A3 |= (long)(input[index++] & 0xff) << j;
            }
        }

        private void PackBlock(Span<byte> output)
        {
            int index = 0;

            for (int j = 0; j != BC; j += 8)
            {
                output[index++] = (byte)(A0 >> j);
                output[index++] = (byte)(A1 >> j);
                output[index++] = (byte)(A2 >> j);
                output[index++] = (byte)(A3 >> j);
            }
        }
    }
}
