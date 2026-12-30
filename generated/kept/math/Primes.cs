using System;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Math
{
    partial class Primes
    {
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
    }
}
