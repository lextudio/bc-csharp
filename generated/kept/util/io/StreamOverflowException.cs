using System;
using System.IO;
using System.Runtime.Serialization;

namespace Org.BouncyCastle.Utilities.IO
{
    partial class StreamOverflowException
    {
        /// <summary>Create a new <see cref="StreamOverflowException"/>.</summary>
        public StreamOverflowException()
            : base()
        {
        }

        /// <summary>Create a new <see cref="StreamOverflowException"/>.</summary>
        /// <param name="message">The message.</param>
        /// <param name="innerException">The inner exception.</param>
        public StreamOverflowException(string message, Exception innerException)
            : base(message, innerException)
        {
        }

        /// <summary>Create a new <see cref="StreamOverflowException"/>.</summary>
        /// <param name="info">The serialization information.</param>
        /// <param name="context">The streaming context.</param>
        [Obsolete(Exceptions.SYSLIB0051_Message, DiagnosticId="SYSLIB0051", UrlFormat="https://aka.ms/dotnet-warnings/{0}")]
        protected StreamOverflowException(SerializationInfo info, StreamingContext context)
            : base(info, context)
        {
        }
    }
}
