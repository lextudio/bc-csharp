using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC.Multiplier;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Generators
{
    partial class DHKeyGeneratorHelper
    {
        /// <summary>
        /// Refuse a private value length l below twice the security strength of p (the 2s floor of SP 800-56A Rev3
        /// sec. 5.6.1.1), unless <see cref="Properties.DHAllowShortPrivateValue"/> is set.
        /// </summary>
        /// <remarks>
        /// l may come with parameters chosen by someone else, and an l-bit private value can be recovered with about
        /// 2^(l/2) work. See <see cref="SecurityStrengthFor(BigInteger)"/> for the strength used.
        /// </remarks>
        internal static void CheckPrivateValueLength(BigInteger p, int l, string paramName)
        {
            if (l == 0)
                return;

            int minL = 2 * SecurityStrengthFor(p);
            if (l < minL && !Properties.GetBoolean(Properties.DHAllowShortPrivateValue, defaultValue: false))
            {
                throw new ArgumentException(
                    $"when l value specified, it must not be less than {minL} for a {p.BitLength} bit p", paramName);
            }
        }
    }
}
