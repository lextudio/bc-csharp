using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class NoekeonEngine
    {
        // Block and key size, as well as the amount of rounds.
        private const int Size = 16;

        /// <inheritdoc/>
        public virtual int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (!_initialised)
                throw new InvalidOperationException(AlgorithmName + " not initialised");

            Check.DataLength(input, Size, "input buffer too short");
            Check.OutputLength(output, Size, "output buffer too short");

            return _forEncryption
                ? EncryptBlock(input, output)
                : DecryptBlock(input, output);
        }
    }
}
