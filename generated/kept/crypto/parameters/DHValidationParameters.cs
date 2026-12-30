using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class DHValidationParameters
    {

        /// <summary>Determine whether these parameters are equal to another instance.</summary>
        /// <param name="other">The instance to compare with.</param>
        /// <returns>true if the parameters are equal, false otherwise.</returns>
        protected bool Equals(DHValidationParameters other) =>
            counter == other.counter && Arrays.AreEqual(this.seed, other.seed);
    }
}
