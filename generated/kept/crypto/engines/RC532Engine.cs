using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class RC532Engine
    {

        /// <inheritdoc/>
        public virtual int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            return forEncryption
                ? EncryptBlock(input, output)
                : DecryptBlock(input, output);
        }

        private int EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            int A = (int)Pack.LE_To_UInt32(input) + _S[0];
            int B = (int)Pack.LE_To_UInt32(input[4..]) + _S[1];

            for (int i = 1; i <= _noRounds; i++)
            {
                A = Integers.RotateLeft(A ^ B, B) + _S[2*i];
                B = Integers.RotateLeft(B ^ A, A) + _S[2*i+1];
            }

            Pack.UInt32_To_LE((uint)A, output);
            Pack.UInt32_To_LE((uint)B, output[4..]);

            return 8;
        }

        private int DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            int A = (int)Pack.LE_To_UInt32(input);
            int B = (int)Pack.LE_To_UInt32(input[4..]);

            for (int i = _noRounds; i >= 1; i--)
            {
                B = Integers.RotateRight(B - _S[2*i+1], A) ^ A;
                A = Integers.RotateRight(A - _S[2*i],   B) ^ B;
            }

            Pack.UInt32_To_LE((uint)(A - _S[0]), output);
            Pack.UInt32_To_LE((uint)(B - _S[1]), output[4..]);

            return 8;
        }
    }
}
