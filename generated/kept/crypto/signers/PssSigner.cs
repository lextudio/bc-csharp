using System;

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial class PssSigner
    {

        /// <summary>Create a new <see cref="PssSigner"/>.</summary>
        /// <param name="cipher">The cipher.</param>
        /// <param name="digest">The digest.</param>
        public PssSigner(IAsymmetricBlockCipher cipher, IDigest digest)
            : this(cipher, digest, digest.GetDigestSize())
        {
        }

        /// <inheritdoc/>
        public virtual string AlgorithmName => mgfDigest.AlgorithmName + "withRSAandMGF1";

        /// <inheritdoc/>
        public virtual void BlockUpdate(ReadOnlySpan<byte> input) => contentDigest1.BlockUpdate(input);

        /// <inheritdoc/>
        public virtual int GetMaxSignatureSize() => cipher.GetOutputBlockSize();
    }
}
