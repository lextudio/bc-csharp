using System;

using Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Tls
{
    partial class SignatureScheme
    {

        /*
         * draft-reddy-tls-slhdsa-01
         */
        internal const int slhdsa_sha2_128s = 0x0911;
        internal const int slhdsa_sha2_128f = 0x0912;
        internal const int slhdsa_sha2_192s = 0x0913;
        internal const int slhdsa_sha2_192f = 0x0914;
        internal const int slhdsa_sha2_256s = 0x0915;
        internal const int slhdsa_sha2_256f = 0x0916;
        internal const int slhdsa_shake_128s = 0x0917;
        internal const int slhdsa_shake_128f = 0x0918;
        internal const int slhdsa_shake_192s = 0x0919;
        internal const int slhdsa_shake_192f = 0x091A;
        internal const int slhdsa_shake_256s = 0x091B;
        internal const int slhdsa_shake_256f = 0x091C;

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
