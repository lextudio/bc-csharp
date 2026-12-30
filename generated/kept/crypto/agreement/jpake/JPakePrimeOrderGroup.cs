using System;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Crypto.Agreement.JPake
{
    partial class JPakePrimeOrderGroup
    {

        private static void CheckGroup(BigInteger p, BigInteger q, BigInteger g)
        {
            if (!p.Subtract(JPakeUtilities.One).Mod(q).Equals(JPakeUtilities.Zero))
                throw new ArgumentException("p-1 must be evenly divisible by q");
            if (g.CompareTo(BigInteger.Two) < 0 || g.CompareTo(p) >= 0)
                throw new ArgumentException("g must be in [2, p-1]");
            if (!g.ModPow(q, p).Equals(JPakeUtilities.One))
                throw new ArgumentException("g^q mod p must equal 1");

            // Note these checks do not guarantee that p and q are prime.
            // We just have reasonable certainty that they are prime.
            if (!p.IsProbablePrime(20))
                throw new ArgumentException("p must be prime");
            if (!q.IsProbablePrime(20))
                throw new ArgumentException("q must be prime");
        }
    }
}
