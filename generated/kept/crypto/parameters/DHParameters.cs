using System;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class DHParameters
    {
        private const int DefaultMinimumLength = 160;

        /// <summary>Determine whether these parameters are equal to another instance.</summary>
        /// <param name="other">The instance to compare with.</param>
        /// <returns>true if the parameters are equal, false otherwise.</returns>
        protected virtual bool Equals(DHParameters other)
        {
            return p.Equals(other.p)
                && g.Equals(other.g)
                && Objects.Equals(q, other.q);
        }
    }
}
