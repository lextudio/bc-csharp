using System;
using System.IO;

namespace Org.BouncyCastle.Tls.Crypto
{
    partial interface Tls13Verifier
    {
        /// <exception cref="IOException"/>
        Stream Stream  => throw new System.NotSupportedException();
    }
}
