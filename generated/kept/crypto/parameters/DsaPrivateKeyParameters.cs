using System;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class DsaPrivateKeyParameters
    {

        /// <inheritdoc/>
        public override bool Equals(object obj)
        {
            if (obj == this)
                return true;

            return obj is DsaPrivateKeyParameters other
                && Equals(other);
        }

        /// <summary>Determine whether these parameters are equal to another instance.</summary>
        /// <param name="other">The instance to compare with.</param>
        /// <returns>true if the parameters are equal, false otherwise.</returns>
        protected bool Equals(DsaPrivateKeyParameters other) =>
            x.Equals(other.x) && base.Equals(other);

        /// <inheritdoc/>
        public override int GetHashCode() => x.GetHashCode() ^ base.GetHashCode();
    }
}
