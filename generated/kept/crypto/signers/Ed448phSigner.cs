using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC.Rfc8032;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial class Ed448phSigner
    {

        /// <inheritdoc/>
        public virtual string AlgorithmName
        {
            get { return "Ed448ph"; }
        }

        /// <inheritdoc/>
        public virtual void BlockUpdate(ReadOnlySpan<byte> input)
        {
            prehash.BlockUpdate(input);
        }

        /// <summary>Length in bytes of an Ed448ph signature (114).</summary>
        public virtual int GetMaxSignatureSize() => Ed448.SignatureSize;
    }
}
