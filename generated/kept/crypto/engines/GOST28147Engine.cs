using System;
using System.Collections.Generic;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class Gost28147Engine
    {
        private const int  BlockSize = 8;

        /// <inheritdoc/>
        public virtual int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (workingKey == null)
                throw new InvalidOperationException("Gost28147 engine not initialised");

            Check.DataLength(input, BlockSize, "input buffer too short");
            Check.OutputLength(output, BlockSize, "output buffer too short");

            Gost28147Func(workingKey, input, output);

            return BlockSize;
        }

        private int Gost28147_mainStep(int n1, int key)
        {
            int cm = (key + n1); // CM1

            // S-box replacing

            int om = S[  0 + ((cm >> (0 * 4)) & 0xF)] << (0 * 4);
            om += S[ 16 + ((cm >> (1 * 4)) & 0xF)] << (1 * 4);
            om += S[ 32 + ((cm >> (2 * 4)) & 0xF)] << (2 * 4);
            om += S[ 48 + ((cm >> (3 * 4)) & 0xF)] << (3 * 4);
            om += S[ 64 + ((cm >> (4 * 4)) & 0xF)] << (4 * 4);
            om += S[ 80 + ((cm >> (5 * 4)) & 0xF)] << (5 * 4);
            om += S[ 96 + ((cm >> (6 * 4)) & 0xF)] << (6 * 4);
            om += S[112 + ((cm >> (7 * 4)) & 0xF)] << (7 * 4);

// return om << 11 | om >>> (32-11); // 11-leftshift
            int omLeft = om << 11;
            int omRight = (int)(((uint) om) >> (32 - 11)); // Note: Casts required to get unsigned bit rotation

            return omLeft | omRight;
        }

        private void Gost28147Func(int[] workingKey, ReadOnlySpan<byte> input, Span<byte> output)
        {
            int N1 = (int)Pack.LE_To_UInt32(input);
            int N2 = (int)Pack.LE_To_UInt32(input[4..]);
            int tmp;  //tmp -> for saving N1

            if (this.forEncryption)
            {
            for(int k = 0; k < 3; k++)  // 1-24 steps
            {
                for(int j = 0; j < 8; j++)
                {
                    tmp = N1;
                    int step = Gost28147_mainStep(N1, workingKey[j]);
                    N1 = N2 ^ step; // CM2
                    N2 = tmp;
                }
            }
            for(int j = 7; j > 0; j--)  // 25-31 steps
            {
                tmp = N1;
                N1 = N2 ^ Gost28147_mainStep(N1, workingKey[j]); // CM2
                N2 = tmp;
            }
            }
            else //decrypt
            {
            for(int j = 0; j < 8; j++)  // 1-8 steps
            {
                tmp = N1;
                N1 = N2 ^ Gost28147_mainStep(N1, workingKey[j]); // CM2
                N2 = tmp;
            }
            for(int k = 0; k < 3; k++)  //9-31 steps
            {
                for(int j = 7; j >= 0; j--)
                {
                    if ((k == 2) && (j==0))
                    {
                        break; // break 32 step
                    }
                    tmp = N1;
                    N1 = N2 ^ Gost28147_mainStep(N1, workingKey[j]); // CM2
                    N2 = tmp;
                }
            }
            }

            N2 = N2 ^ Gost28147_mainStep(N1, workingKey[0]);  // 32 step (N1=N1)

            Pack.UInt32_To_LE((uint)N1, output);
            Pack.UInt32_To_LE((uint)N2, output[4..]);
        }
    }
}
