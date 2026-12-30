using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial class Iso9796d2PssSigner
    {

        /// <inheritdoc/>
        public virtual string AlgorithmName => digest.AlgorithmName + "with" + "ISO9796-2S2";

        /// <inheritdoc/>
        public virtual void BlockUpdate(ReadOnlySpan<byte> input)
        {
            if (preSig == null)
            {
                while (!input.IsEmpty && messageLength < mBuf.Length)
                {
                    this.Update(input[0]);
                    input = input[1..];
                }
            }

            if (!input.IsEmpty)
            {
                digest.BlockUpdate(input);
            }
        }

        /// <inheritdoc/>
        public virtual int GetMaxSignatureSize() => cipher.GetOutputBlockSize();
    }
}
