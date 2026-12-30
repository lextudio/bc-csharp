using System;

using Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Tls
{
    partial class SignatureScheme
    {

        /// <summary>Determine whether a signature scheme is one of the ML-DSA schemes.</summary>
        /// <param name="signatureScheme">The signature scheme.</param>
        /// <returns>true if the scheme is an ML-DSA scheme, false otherwise.</returns>
        public static bool IsMLDsaScheme(int signatureScheme)
        {
            switch (signatureScheme)
            {
            case mldsa44:
            case mldsa65:
            case mldsa87:
                return true;
            default:
                return false;
            }
        }
    }
}
