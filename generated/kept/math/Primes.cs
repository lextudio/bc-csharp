using System;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Math
{
    partial class Primes
    {

        private static readonly BigInteger One = BigInteger.One;
        private static readonly BigInteger Two = BigInteger.Two;
        private static readonly BigInteger Three = BigInteger.Three;
        partial class MROutput
        {

            /// <summary>
            /// Gets a value indicating whether the status is PROVABLY COMPOSITE AND NOT A POWER OF A PRIME.
            /// </summary>
            /// <remarks>
            /// <c>true</c> when the candidate was proven composite without a factor being found, which also proves it
            /// is not a power of a prime. This is the expected result for a valid RSA modulus. When a factor is found
            /// instead, the candidate may be a power of a prime, or have been factored by the test.
            /// </remarks>
            public bool IsProvablyCompositeNotPrimePower => provablyComposite && factor == null;
        }

        private static bool IsPrime32(uint x)
        {
            /*
             * Use wheel factorization with 2, 3, 5 to select trial divisors.
             */

            if (x < 32)
                return ((1 << (int)x) & 0b0010_0000_1000_1010_0010_1000_1010_1100) != 0;

            if (((1 << (int)(x % 30U)) & 0b1010_0000_1000_1010_0010_1000_1000_0010U) == 0)
                return false;

            uint[] ds = new uint[]{ 1, 7, 11, 13, 17, 19, 23, 29 };
            uint b = 0;
            for (int pos = 1;; pos = 0)
            {
                /*
                 * Trial division by wheel-selected divisors
                 */
                while (pos < ds.Length)
                {
                    uint d = b + ds[pos];
                    if (x % d == 0)
                        return false;

                    ++pos;
                }

                b += 30;

                if ((b >> 16 != 0) || (b * b >= x))
                    return true;
            }
        }
    }
}
