using System;

namespace Org.BouncyCastle.Crypto
{
    partial interface IDigest
    {

        /// <summary>Return the size, in bytes, of the internal buffer used by this digest.</summary>
        /// <returns>The size, in bytes, of the internal buffer used by this digest.</returns>
        int GetByteLength() => throw new System.NotSupportedException();
    }
}
