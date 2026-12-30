using System;
using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Tls
{
    partial class TlsExtensionsUtilities
    {

        /// <summary>Add an extension with empty data to a table.</summary>
        /// <param name="extensions">The table to add to.</param>
        /// <param name="extType">The extension type.</param>
        public static void AddEmptyExtensionData(IDictionary<int, byte[]> extensions, int extType)
        {
            extensions[extType] = CreateEmptyExtensionData();
        }
    }
}
