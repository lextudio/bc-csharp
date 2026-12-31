using System;
using System.IO;

namespace Org.BouncyCastle.Tls.Crypto
{
    partial interface ITlsSecret
    {

        /// <summary>Gets the length.</summary>
        int Length  => throw new System.NotSupportedException();
    }
}
