using System;
using System.IO;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC.Rfc8032;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial class Ed25519Signer
    {

        /// <inheritdoc/>
        public virtual string AlgorithmName
        {
            get { return "Ed25519"; }
        }

        /// <inheritdoc/>
        public virtual void BlockUpdate(ReadOnlySpan<byte> input)
        {
            buffer.Write(input);
        }

        /// <summary>Length in bytes of an Ed25519 signature (64).</summary>
        public virtual int GetMaxSignatureSize() => Ed25519.SignatureSize;
    }
}
