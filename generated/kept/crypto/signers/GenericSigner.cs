using System;

using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial class GenericSigner
    {

        /// <inheritdoc/>
        public virtual string AlgorithmName => $"Generic({engine.AlgorithmName}/{digest.AlgorithmName})";

        /// <inheritdoc/>
        public virtual void BlockUpdate(ReadOnlySpan<byte> input) => digest.BlockUpdate(input);

        /// <inheritdoc/>
        public virtual int GetMaxSignatureSize() => engine.GetOutputBlockSize();
    }
}
