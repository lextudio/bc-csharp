using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Crypto.Agreement.JPake
{
    partial class JPakePrimeOrderGroups
    {

        // The pre-approved groups skip the checks, through the constructor that is obsolete for anyone else
        internal static JPakePrimeOrderGroup Create(string p, string q, string g)
        {
            return new JPakePrimeOrderGroup(new BigInteger(p, 16), new BigInteger(q, 16), new BigInteger(g, 16),
                skipChecks: true);
        }
    }
}
