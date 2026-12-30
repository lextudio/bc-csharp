using System;
using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Tls.Crypto;

namespace Org.BouncyCastle.Tls
{
    partial class Certificate
    {
        private static readonly TlsCertificate[] EmptyCerts = Array.Empty<TlsCertificate>();
        private static readonly CertificateEntry[] EmptyCertEntries = Array.Empty<CertificateEntry>();

        private static void CalculateEndPointHash(TlsContext context, TlsCertificate cert, byte[] encoding,
            Stream output)
        {
            byte[] endPointHash = TlsUtilities.CalculateEndPointHash(context, cert, encoding);
            if (endPointHash != null && endPointHash.Length > 0)
            {
                output.Write(endPointHash, 0, endPointHash.Length);
            }
        }
    }
}
