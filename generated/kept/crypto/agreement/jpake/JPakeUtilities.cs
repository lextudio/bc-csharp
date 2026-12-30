using System;

using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Agreement.JPake
{
    partial class JPakeUtilities
    {

        /// <summary>Converts the given password (UTF8 encoded) to a BigInteger mod q.</summary>
        public static BigInteger CalculateS(BigInteger q, ReadOnlySpan<char> password)
        {
            return CalculateS(q, Strings.ToUtf8ByteArray(password));
        }
    }
}
