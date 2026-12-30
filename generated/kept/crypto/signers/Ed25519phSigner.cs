using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC.Rfc8032;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial class Ed25519phSigner
    {

        /// <inheritdoc/>
        public virtual string AlgorithmName
        {
            get { return "Ed25519ph"; }
        }

        /// <inheritdoc/>
        public virtual void BlockUpdate(ReadOnlySpan<byte> input)
        {
            prehash.BlockUpdate(input);
        }

        /// <summary>Length in bytes of an Ed25519ph signature (64).</summary>
        public virtual int GetMaxSignatureSize() => Ed25519.SignatureSize;
    }
}
