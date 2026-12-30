using System;
using System.IO;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Tls.Crypto.Impl.BC
{
    partial class BcTlsCertificate
    {

        /// <summary>Gets the underlying X.509 certificate structure.</summary>
        public virtual X509CertificateStructure X509CertificateStructure => m_certificate;
    }
}
