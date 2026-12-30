using System;
using System.Runtime.Serialization;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1
{
    partial class Asn1ParsingException
    {
        /// <summary>Create a new <see cref="Asn1ParsingException"/>.</summary>
        public Asn1ParsingException()
            : base()
        {
        }

        /// <summary>Create a new <see cref="Asn1ParsingException"/>.</summary>
        /// <param name="info">The serialization information.</param>
        /// <param name="context">The streaming context.</param>
        [Obsolete(Exceptions.SYSLIB0051_Message, DiagnosticId="SYSLIB0051", UrlFormat="https://aka.ms/dotnet-warnings/{0}")]
        protected Asn1ParsingException(SerializationInfo info, StreamingContext context)
            : base(info, context)
        {
        }
    }
}
