using System;
using System.Runtime.Serialization;

namespace Org.BouncyCastle.Utilities
{
    partial class MemoableResetException
    {
        /// <summary>Create a new <see cref="MemoableResetException"/>.</summary>
        public MemoableResetException()
            : base()
        {
        }

        /// <summary>Create a new <see cref="MemoableResetException"/>.</summary>
        /// <param name="message">The message.</param>
        /// <param name="innerException">The inner exception.</param>
        public MemoableResetException(string message, Exception innerException)
            : base(message, innerException)
        {
        }

        /// <summary>Create a new <see cref="MemoableResetException"/>.</summary>
        /// <param name="info">The serialization information.</param>
        /// <param name="context">The streaming context.</param>
        [Obsolete(Exceptions.SYSLIB0051_Message, DiagnosticId="SYSLIB0051", UrlFormat="https://aka.ms/dotnet-warnings/{0}")]
        protected MemoableResetException(SerializationInfo info, StreamingContext context)
            : base(info, context)
        {
        }
    }
}
