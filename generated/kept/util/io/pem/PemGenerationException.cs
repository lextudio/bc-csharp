using System;
using System.Runtime.Serialization;

namespace Org.BouncyCastle.Utilities.IO.Pem
{
    partial class PemGenerationException
    {
        /// <summary>Create a new <see cref="PemGenerationException"/>.</summary>
        public PemGenerationException()
            : base()
        {
        }

        /// <summary>Create a new <see cref="PemGenerationException"/>.</summary>
        /// <param name="info">The serialization information.</param>
        /// <param name="context">The streaming context.</param>
        [Obsolete(Exceptions.SYSLIB0051_Message, DiagnosticId="SYSLIB0051", UrlFormat="https://aka.ms/dotnet-warnings/{0}")]
        protected PemGenerationException(SerializationInfo info, StreamingContext context)
            : base(info, context)
        {
        }
    }
}
