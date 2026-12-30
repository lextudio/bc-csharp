using System;
using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Ocsp;

namespace Org.BouncyCastle.Tls
{
    partial class CertificateStatus
    {

        private static bool IsOcspResponseList(object response) => response is IList<OcspResponse> v && v.Count > 0;

        /// <exception cref="IOException"/>
        private static OcspResponse ParseOcspResponse(byte[] derEncoding) =>
            TlsUtilities.ReadDerEncoding(derEncoding, OcspResponse.GetOptional);
    }
}
