using System;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial class DsaDigestSigner
    {

        /// <inheritdoc/>
        public virtual string AlgorithmName => digest.AlgorithmName + "with" + dsa.AlgorithmName;

        /// <inheritdoc/>
        public virtual void BlockUpdate(ReadOnlySpan<byte> input) => digest.BlockUpdate(input);

        /// <inheritdoc/>
        public virtual int GetMaxSignatureSize() => encoding.GetMaxEncodingSize(GetOrder());
    }
}
