using System;
using System.IO;

using Org.BouncyCastle.Tls.Crypto;

namespace Org.BouncyCastle.Tls
{
    partial class AbstractTlsPeer
    {

        /// <inheritdoc/>
        [Obsolete("Will be removed")]
        public virtual bool IgnoreCorruptDtlsRecords => false;
    }
}
