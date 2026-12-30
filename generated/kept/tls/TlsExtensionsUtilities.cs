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

        /// <summary>
        /// Drop the "status_request"/"status_request_v2" echoes a stored session may be carrying, for a server about to
        /// replay that session's extensions on an abbreviated handshake.
        /// </summary>
        /// <remarks>
        /// The echo announces a CertificateStatus message to follow, and an abbreviated handshake sends neither a
        /// Certificate nor a CertificateStatus - so replaying it leaves the client with an extension that answers
        /// nothing, and one the resuming ClientHello may not even have offered. RFC 5246 sec. 7.4.1.4 has a client
        /// abort with unsupported_extension over an extension it did not request, so this is not something to leave to
        /// the client's forbearance.
        /// </remarks>
        internal static void RemoveStatusRequestExtensions(IDictionary<int, byte[]> extensions)
        {
            if (extensions != null)
            {
                extensions.Remove(ExtensionType.status_request);
                extensions.Remove(ExtensionType.status_request_v2);
            }
        }

        /// <summary>Add an extension with empty data to a table.</summary>
        /// <param name="extensions">The table to add to.</param>
        /// <param name="extType">The extension type.</param>
        public static void AddEmptyExtensionData(IDictionary<int, byte[]> extensions, int extType)
        {
            extensions[extType] = CreateEmptyExtensionData();
        }

        /// <exception cref="IOException"/>
        private static byte[] PatchOpaque16(MemoryStream buf)
        {
            int length = Convert.ToInt32(buf.Length) - 2;
            TlsUtilities.CheckUint16(length);
            byte[] extensionData = buf.ToArray();
            TlsUtilities.WriteUint16(length, extensionData, 0);
            return extensionData;
        }
    }
}
