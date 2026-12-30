using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class HC128Engine
    {

        private static uint F1(uint x)
        {
            return Integers.RotateRight(x, 7) ^ Integers.RotateRight(x, 18) ^ (x >> 3);
        }

        private static uint F2(uint x)
        {
            return Integers.RotateRight(x, 17) ^ Integers.RotateRight(x, 19) ^ (x >> 10);
        }

        private uint G1(uint x, uint y, uint z)
        {
            return (Integers.RotateRight(x, 10) ^ Integers.RotateRight(z, 23)) + Integers.RotateRight(y, 8);
        }

        private uint G2(uint x, uint y, uint z)
        {
            return (Integers.RotateLeft(x, 10) ^ Integers.RotateLeft(z, 23)) + Integers.RotateLeft(y, 8);
        }

        private static uint Mod1024(uint x)
        {
            return x & 0x3FF;
        }

        private static uint Mod512(uint x)
        {
            return x & 0x1FF;
        }

        private static uint Dim(uint x, uint y)
        {
            return Mod512(x - y);
        }

        /// <inheritdoc/>
        public virtual void ProcessBytes(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (!initialised)
                throw new InvalidOperationException(AlgorithmName + " not initialised");

            Check.OutputLength(output, input.Length, "output buffer too short");

            for (int i = 0; i < input.Length; i++)
            {
                output[i] = (byte)(input[i] ^ GetByte());
            }
        }
    }
}
