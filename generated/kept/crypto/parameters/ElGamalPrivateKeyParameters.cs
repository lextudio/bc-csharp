using System;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class ElGamalPrivateKeyParameters
    {

        /// <summary>Determine whether these parameters are equal to another instance.</summary>
        /// <param name="other">The instance to compare with.</param>
        /// <returns>true if the parameters are equal, false otherwise.</returns>
        protected bool Equals(
            ElGamalPrivateKeyParameters other)
        {
            return other.x.Equals(x) && base.Equals(other);
        }
    }
}
