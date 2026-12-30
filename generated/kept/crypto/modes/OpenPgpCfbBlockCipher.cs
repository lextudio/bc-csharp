using System;

using Org.BouncyCastle.Crypto.Parameters;

namespace Org.BouncyCastle.Crypto.Modes
{
    partial class OpenPgpCfbBlockCipher
: IBlockCipherMode
    {

        /// <inheritdoc/>
        public bool IsPartialBlockOkay
        {
            get { return true; }
        }

        /// <inheritdoc/>
        public int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            return forEncryption
                ? EncryptBlock(input, output)
                : DecryptBlock(input, output);
        }

        private int EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            Check.DataLength(input, blockSize, "input buffer too short");
            Check.OutputLength(output, blockSize, "output buffer too short");

            if (count > blockSize)
            {
                FR[blockSize - 2] = output[0] = EncryptByte(input[0], blockSize - 2);
                FR[blockSize - 1] = output[1] = EncryptByte(input[1], blockSize - 1);

                cipher.ProcessBlock(FR, FRE);

                for (int n = 2; n < blockSize; n++)
                {
                    FR[n - 2] = output[n] = EncryptByte(input[n], n - 2);
                }
            }
            else if (count == 0)
            {
                cipher.ProcessBlock(FR, FRE);

                for (int n = 0; n < blockSize; n++)
                {
                    FR[n] = output[n] = EncryptByte(input[n], n);
                }

                count += blockSize;
            }
            else if (count == blockSize)
            {
                cipher.ProcessBlock(FR, FRE);

                output[0] = EncryptByte(input[0], 0);
                output[1] = EncryptByte(input[1], 1);

                //
                // do reset
                //
                Array.Copy(FR, 2, FR, 0, blockSize - 2);
                output[..2].CopyTo(FR.AsSpan(blockSize - 2));

                cipher.ProcessBlock(FR, FRE);

                for (int n = 2; n < blockSize; n++)
                {
                    FR[n - 2] = output[n] = EncryptByte(input[n], n - 2);
                }

                count += blockSize;
            }

            return blockSize;
        }

        private int DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            Check.DataLength(input, blockSize, "input buffer too short");
            Check.OutputLength(output, blockSize, "output buffer too short");

            if (count > blockSize)
            {
                byte inVal = input[0];
                FR[blockSize - 2] = inVal;
                output[0] = EncryptByte(inVal, blockSize - 2);

                inVal = input[1];
                FR[blockSize - 1] = inVal;
                output[1] = EncryptByte(inVal, blockSize - 1);

                cipher.ProcessBlock(FR, FRE);

                for (int n = 2; n < blockSize; n++)
                {
                    inVal = input[n];
                    FR[n - 2] = inVal;
                    output[n] = EncryptByte(inVal, n - 2);
                }
            }
            else if (count == 0)
            {
                cipher.ProcessBlock(FR, FRE);

                for (int n = 0; n < blockSize; n++)
                {
                    FR[n] = input[n];
                    output[n] = EncryptByte(input[n], n);
                }

                count += blockSize;
            }
            else if (count == blockSize)
            {
                cipher.ProcessBlock(FR, 0, FRE, 0);

                byte inVal1 = input[0];
                byte inVal2 = input[1];
                output[0] = EncryptByte(inVal1, 0);
                output[1] = EncryptByte(inVal2, 1);

                Array.Copy(FR, 2, FR, 0, blockSize - 2);

                FR[blockSize - 2] = inVal1;
                FR[blockSize - 1] = inVal2;

                cipher.ProcessBlock(FR, 0, FRE, 0);

                for (int n = 2; n < blockSize; n++)
                {
                    byte inVal = input[n];
                    FR[n - 2] = inVal;
                    output[n] = EncryptByte(inVal, n - 2);
                }

                count += blockSize;
            }

            return blockSize;
        }
    }
}
