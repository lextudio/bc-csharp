using System;
using System.Runtime.Serialization;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Tls.Crypto
{
    partial class TlsCryptoException
    {
        /// <summary>Create a new <see cref="TlsCryptoException"/>.</summary>
        public TlsCryptoException()
            : base()
        {
        }

        /// <summary>Create a new <see cref="TlsCryptoException"/>.</summary>
        /// <param name="info">The serialization information.</param>
        /// <param name="context">The streaming context.</param>
        [Obsolete(Exceptions.SYSLIB0051_Message, DiagnosticId="SYSLIB0051", UrlFormat="https://aka.ms/dotnet-warnings/{0}")]
        protected TlsCryptoException(SerializationInfo info, StreamingContext context)
            : base(info, context)
        {
        }
    }
}
