using System;
using System.Runtime.Serialization;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto
{
    partial class ExhaustedPrivateKeyException
    {
        public ExhaustedPrivateKeyException()
            : base()
        {
        }

        public ExhaustedPrivateKeyException(string message, Exception innerException)
            : base(message, innerException)
        {
        }

        [Obsolete(Exceptions.SYSLIB0051_Message, DiagnosticId="SYSLIB0051", UrlFormat="https://aka.ms/dotnet-warnings/{0}")]
        protected ExhaustedPrivateKeyException(SerializationInfo info, StreamingContext context)
            : base(info, context)
        {
        }
    }
}
