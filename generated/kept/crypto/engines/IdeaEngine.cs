using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class IdeaEngine
    {
        private const int Base = 0x10001;
        private const int BlockSize = 8;
        private const int Mask = 0xFFFF;

        /// <inheritdoc/>
        public virtual int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (workingKey == null)
                throw new InvalidOperationException("IDEA engine not initialised");

            Check.DataLength(input, BlockSize, "input buffer too short");
            Check.OutputLength(output, BlockSize, "output buffer too short");

            IdeaFunc(workingKey, input, output);
            return BlockSize;
        }

        private void IdeaFunc(int[] workingKey, ReadOnlySpan<byte> input, Span<byte> output)
        {
            int x0 = Pack.BE_To_UInt16(input);
            int x1 = Pack.BE_To_UInt16(input[2..]);
            int x2 = Pack.BE_To_UInt16(input[4..]);
            int x3 = Pack.BE_To_UInt16(input[6..]);
            int keyOff = 0, t0, t1;
            for (int round = 0; round < 8; round++)
            {
                x0 = Mul(x0, workingKey[keyOff++]);
                x1 += workingKey[keyOff++];
                x1 &= Mask;
                x2 += workingKey[keyOff++];
                x2 &= Mask;
                x3 = Mul(x3, workingKey[keyOff++]);
                t0 = x1;
                t1 = x2;
                x2 ^= x0;
                x1 ^= x3;
                x2 = Mul(x2, workingKey[keyOff++]);
                x1 += x2;
                x1 &= Mask;
                x1 = Mul(x1, workingKey[keyOff++]);
                x2 += x1;
                x2 &= Mask;
                x0 ^= x1;
                x3 ^= x2;
                x1 ^= t1;
                x2 ^= t0;
            }
            Pack.UInt16_To_BE((ushort)Mul(x0, workingKey[keyOff++]), output);
            Pack.UInt16_To_BE((ushort)(x2 + workingKey[keyOff++]), output[2..]);  /* NB: Order */
            Pack.UInt16_To_BE((ushort)(x1 + workingKey[keyOff++]), output[4..]);
            Pack.UInt16_To_BE((ushort)Mul(x3, workingKey[keyOff]), output[6..]);
        }
    }
}
