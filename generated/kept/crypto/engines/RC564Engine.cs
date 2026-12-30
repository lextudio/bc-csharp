using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class RC564Engine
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
            long A = (long)Pack.LE_To_UInt64(input) + _S[0];
            long B = (long)Pack.LE_To_UInt64(input[8..]) + _S[1];

            for (int i = 1; i <= _noRounds; i++)
            {
                A = Longs.RotateLeft(A ^ B, (int)B) + _S[2*i];
                B = Longs.RotateLeft(B ^ A, (int)A) + _S[2*i+1];
            }

            Pack.UInt64_To_LE((ulong)A, output);
            Pack.UInt64_To_LE((ulong)B, output[8..]);

            return 16;
        }

        private int DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            long A = (long)Pack.LE_To_UInt64(input);
            long B = (long)Pack.LE_To_UInt64(input[8..]);

            for (int i = _noRounds; i >= 1; i--)
            {
                B = Longs.RotateRight(B - _S[2*i+1], (int)A) ^ A;
                A = Longs.RotateRight(A - _S[2*i], (int)B) ^ B;
            }

            Pack.UInt64_To_LE((ulong)(A - _S[0]), output);
            Pack.UInt64_To_LE((ulong)(B - _S[1]), output[8..]);

            return 16;
        }
    }
}
