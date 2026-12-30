using System;
using System.IO;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC.Rfc8032;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial class Ed25519ctxSigner
    {

        /// <inheritdoc/>
        public virtual string AlgorithmName
        {
            get { return "Ed25519ctx"; }
        }

        /// <inheritdoc/>
        public virtual void BlockUpdate(ReadOnlySpan<byte> input)
        {
            buffer.Write(input);
        }

        /// <summary>Length in bytes of an Ed25519ctx signature (64).</summary>
        public virtual int GetMaxSignatureSize() => Ed25519.SignatureSize;
    }
}
