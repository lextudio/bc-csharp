using System;
using System.IO;
using System.Runtime.Serialization;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg
{
    partial class ArmoredInputException
    {
        /// <summary>Create a new <see cref="ArmoredInputException"/>.</summary>
        public ArmoredInputException()
            : base()
        {
        }

        /// <summary>Create a new <see cref="ArmoredInputException"/>.</summary>
        /// <param name="message">The message.</param>
        /// <param name="innerException">The inner exception.</param>
        public ArmoredInputException(string message, Exception innerException)
            : base(message, innerException)
        {
        }

        /// <summary>Create a new <see cref="ArmoredInputException"/>.</summary>
        /// <param name="info">The serialization information.</param>
        /// <param name="context">The streaming context.</param>
        [Obsolete(Exceptions.SYSLIB0051_Message, DiagnosticId="SYSLIB0051", UrlFormat="https://aka.ms/dotnet-warnings/{0}")]
        protected ArmoredInputException(SerializationInfo info, StreamingContext context)
            : base(info, context)
        {
        }
    }
}
