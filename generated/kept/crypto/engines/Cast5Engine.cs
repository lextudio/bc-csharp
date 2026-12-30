using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class Cast5Engine
    {

        /// <inheritdoc/>
        public virtual int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (_workingKey == null)
                throw new InvalidOperationException(AlgorithmName + " not initialised");

            int blockSize = GetBlockSize();
            Check.DataLength(input, blockSize, "input buffer too short");
            Check.OutputLength(output, blockSize, "output buffer too short");

            if (_encrypting)
            {
                return EncryptBlock(input, output);
            }
            else
            {
                return DecryptBlock(input, output);
            }
        }
    }
}
