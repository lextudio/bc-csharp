using System;
using System.Runtime.Serialization;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    partial class PgpException
    {
        /// <summary>Create a new <see cref="PgpException"/>.</summary>
        public PgpException()
            : base()
        {
        }

        /// <summary>Create a new <see cref="PgpException"/>.</summary>
        /// <param name="info">The serialization information.</param>
        /// <param name="context">The streaming context.</param>
        [Obsolete(Exceptions.SYSLIB0051_Message, DiagnosticId="SYSLIB0051", UrlFormat="https://aka.ms/dotnet-warnings/{0}")]
        protected PgpException(SerializationInfo info, StreamingContext context)
            : base(info, context)
        {
        }
    }
}
