using System;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Generators
{
    partial class BCrypt
    {

        /**
         * Size of the salt parameter in bytes
         */
        internal const int SaltSizeBytes = 16;

        /**
         * Minimum value of cost parameter, equal to log2(bytes of salt)
         */
        internal const int MinCost = 4;

        /**
         * Maximum value of cost parameter (31 == 2,147,483,648)
         */
        internal const int MaxCost = 31;

        /**
         * Maximum size of password == max (unrestricted) size of Blowfish key
         */
        // Blowfish spec limits keys to 448bit/56 bytes to ensure all bits of key affect all ciphertext
        // bits, but technically algorithm handles 72 byte keys and most implementations support this.
        internal const int MaxPasswordBytes = 72;
    }
}
