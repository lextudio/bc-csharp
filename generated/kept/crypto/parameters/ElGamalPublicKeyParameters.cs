using System;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class ElGamalPublicKeyParameters
    {

        /// <summary>Determine whether these parameters are equal to another instance.</summary>
        /// <param name="other">The instance to compare with.</param>
        /// <returns>true if the parameters are equal, false otherwise.</returns>
        protected bool Equals(
            ElGamalPublicKeyParameters other)
        {
            return y.Equals(other.y) && base.Equals(other);
        }
    }
}
