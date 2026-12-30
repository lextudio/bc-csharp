using System;
using System.IO;

namespace Org.BouncyCastle.Tls.Crypto
{
    partial interface TlsStreamSigner
    {
        /// <exception cref="IOException"/>
        Stream Stream  => throw new System.NotSupportedException();
    }
}
