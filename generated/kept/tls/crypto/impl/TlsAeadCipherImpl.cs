using System;
using System.IO;

namespace Org.BouncyCastle.Tls.Crypto.Impl
{
    partial interface ITlsAeadCipherImpl
    {

        /// <summary>Reset the cipher to its initial state.</summary>
        // TODO[api] Remove
        void Reset() => throw new System.NotSupportedException();
    }
}
