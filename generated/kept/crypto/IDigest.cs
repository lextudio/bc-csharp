using System;

namespace Org.BouncyCastle.Crypto
{
    partial interface IDigest
    {

        /// <summary>Return the size, in bytes, of the internal buffer used by this digest.</summary>
        /// <value>The size, in bytes, of the internal buffer used by this digest.</value>
        int ByteLength => throw new System.NotSupportedException();
    }
}
