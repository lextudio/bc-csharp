using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial class Iso9796d2Signer
    {

        /// <inheritdoc/>
        public virtual string AlgorithmName
        {
            get { return digest.AlgorithmName + "with" + "ISO9796-2S1"; }
        }

        /// <inheritdoc/>
        public virtual void BlockUpdate(ReadOnlySpan<byte> input)
        {
            while (!input.IsEmpty && messageLength < mBuf.Length)
            {
                this.Update(input[0]);
                input = input[1..];
            }

            if (!input.IsEmpty)
            {
                digest.BlockUpdate(input);
                messageLength += input.Length;
            }
        }

        /// <inheritdoc/>
        public virtual int GetMaxSignatureSize() => cipher.GetOutputBlockSize();
    }
}
