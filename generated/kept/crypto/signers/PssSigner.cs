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

        private byte[] MaskGeneratorFunction(byte[] z, int zOff, int zLen, int length)
        {
            if (mgfDigest is IXof xof)
            {
                byte[] mask = new byte[length];
                xof.BlockUpdate(z, zOff, zLen);
                xof.OutputFinal(mask, 0, mask.Length);
                return mask;
            }

            return MaskGeneratorFunction1(z, zOff, zLen, length);
        }
    }
}
