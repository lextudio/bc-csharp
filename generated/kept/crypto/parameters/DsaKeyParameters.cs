using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class DsaKeyParameters
    {

        /// <inheritdoc/>
        public override bool Equals(
            object obj)
        {
            if (obj == this)
                return true;

            DsaKeyParameters other = obj as DsaKeyParameters;

            if (other == null)
                return false;

            return Equals(other);
        }
    }
}
