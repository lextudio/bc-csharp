using System;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class DsaParameters
    {

        /// <summary>Determine whether these parameters are equal to another instance.</summary>
        /// <param name="other">The instance to compare with.</param>
        /// <returns>true if the parameters are equal, false otherwise.</returns>
        protected bool Equals(
            DsaParameters other)
        {
            return p.Equals(other.p) && q.Equals(other.q) && g.Equals(other.g);
        }
    }
}
