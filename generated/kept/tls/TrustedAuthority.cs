using System;
using System.IO;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Tls
{
    partial class TrustedAuthority
    {

        private static bool IsSha1Hash(object identifier) => identifier is byte[] bytes && bytes.Length == 20;
    }
}
