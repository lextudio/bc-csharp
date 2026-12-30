using System;
using System.Runtime.Serialization;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    partial class PgpDataValidationException
    {
        /// <summary>Create a new <see cref="PgpDataValidationException"/>.</summary>
        public PgpDataValidationException()
            : base()
        {
        }

        /// <summary>Create a new <see cref="PgpDataValidationException"/>.</summary>
        /// <param name="message">The message.</param>
        /// <param name="innerException">The inner exception.</param>
        public PgpDataValidationException(string message, Exception innerException)
            : base(message, innerException)
        {
        }

        /// <summary>Create a new <see cref="PgpDataValidationException"/>.</summary>
        /// <param name="info">The serialization information.</param>
        /// <param name="context">The streaming context.</param>
        [Obsolete(Exceptions.SYSLIB0051_Message, DiagnosticId="SYSLIB0051", UrlFormat="https://aka.ms/dotnet-warnings/{0}")]
        protected PgpDataValidationException(SerializationInfo info, StreamingContext context)
            : base(info, context)
        {
        }
    }
}
