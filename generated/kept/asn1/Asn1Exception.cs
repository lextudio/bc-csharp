using System;
using System.IO;
using System.Runtime.Serialization;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1
{
    partial class Asn1Exception
    {
        /// <summary>Create a new <see cref="Asn1Exception"/>.</summary>
        public Asn1Exception()
            : base()
        {
        }

        /// <summary>Create a new <see cref="Asn1Exception"/>.</summary>
        /// <param name="info">The serialization information.</param>
        /// <param name="context">The streaming context.</param>
        [Obsolete(Exceptions.SYSLIB0051_Message, DiagnosticId="SYSLIB0051", UrlFormat="https://aka.ms/dotnet-warnings/{0}")]
        protected Asn1Exception(SerializationInfo info, StreamingContext context)
            : base(info, context)
        {
        }
    }
}
