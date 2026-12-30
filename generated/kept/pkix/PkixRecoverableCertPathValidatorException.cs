using System;
using System.Runtime.Serialization;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Pkix
{
    [Serializable]
    internal class PkixRecoverableCertPathValidatorException
        : PkixCertPathValidatorException
    {
        internal PkixRecoverableCertPathValidatorException()
            : base()
        {
        }

        internal PkixRecoverableCertPathValidatorException(string message)
            : base(message)
        {
        }

        internal PkixRecoverableCertPathValidatorException(string message, Exception innerException)
            : base(message, innerException)
        {
        }

        /// <inheritdoc/>
        internal PkixRecoverableCertPathValidatorException(string message, Exception innerException, int index)
            : base(message, innerException, index)
        {
        }

        /// <inheritdoc/>
        internal PkixRecoverableCertPathValidatorException(string message, Exception innerException, int index,
            PkixCertPathValidatorReason reason)
            : base(message, innerException, index, reason)
        {
        }

        [Obsolete(Exceptions.SYSLIB0051_Message, DiagnosticId="SYSLIB0051", UrlFormat="https://aka.ms/dotnet-warnings/{0}")]
        protected PkixRecoverableCertPathValidatorException(SerializationInfo info, StreamingContext context)
            : base(info, context)
        {
        }
    }
}
