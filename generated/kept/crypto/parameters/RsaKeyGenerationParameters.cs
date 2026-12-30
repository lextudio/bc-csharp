using System;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class RsaKeyGenerationParameters
    {

        /// <inheritdoc/>
        public override bool Equals(
            object obj)
        {
            RsaKeyGenerationParameters other = obj as RsaKeyGenerationParameters;

            if (other == null)
            {
                return false;
            }

            return certainty == other.certainty
                && publicExponent.Equals(other.publicExponent);
        }

        /// <inheritdoc/>
        public override int GetHashCode()
        {
            return certainty.GetHashCode() ^ publicExponent.GetHashCode();
        }
    }
}
