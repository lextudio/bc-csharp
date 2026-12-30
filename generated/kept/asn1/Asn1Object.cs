using System;
using System.Diagnostics;
using System.IO;

namespace Org.BouncyCastle.Asn1
{
    partial class Asn1Object
    {

        internal static Asn1Object FromMemoryStream(MemoryStream memoryStream)
        {
            using (var asn1In = new Asn1InputStream(memoryStream))
            {
                Asn1Object result = asn1In.ReadObject();
                if (asn1In.Position != asn1In.Length)
                    throw new IOException("extra data found after object");
                return result;
            }
        }

        internal bool CallAsn1Equals(Asn1Object obj)
        {
            return Asn1Equals(obj);
        }
    }
}
