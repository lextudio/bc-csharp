using System;
using System.IO;
using System.Runtime.Serialization;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Tls
{
    partial class TlsException
    {
        /// <summary>Create a new <see cref="TlsException"/>.</summary>
        public TlsException()
            : base()
        {
        }

        /// <summary>Create a new <see cref="TlsException"/>.</summary>
        /// <param name="info">The serialization information.</param>
        /// <param name="context">The streaming context.</param>
        [Obsolete(Exceptions.SYSLIB0051_Message, DiagnosticId="SYSLIB0051", UrlFormat="https://aka.ms/dotnet-warnings/{0}")]
        protected TlsException(SerializationInfo info, StreamingContext context)
            : base(info, context)
        {
        }
    }
}
