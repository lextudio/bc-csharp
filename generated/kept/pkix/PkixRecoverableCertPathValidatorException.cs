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

        /// <inheritdoc/>
        internal PkixRecoverableCertPathValidatorException(string message, Exception innerException, int index,
            PkixCertPathValidatorReason reason)
            : base(message, innerException, index, reason)
        {
        }
    }
}
