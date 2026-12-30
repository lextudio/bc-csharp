using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class XteaEngine
    {

        /// <inheritdoc/>
        public virtual int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (!_initialised)
                throw new InvalidOperationException(AlgorithmName + " not initialised");

            Check.DataLength(input, block_size, "input buffer too short");
            Check.OutputLength(output, block_size, "output buffer too short");

            return _forEncryption
                ? EncryptBlock(input, output)
                : DecryptBlock(input, output);
        }
    }
}
