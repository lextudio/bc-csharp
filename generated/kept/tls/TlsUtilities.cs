using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Bsi;
using Org.BouncyCastle.Asn1.Eac;
using Org.BouncyCastle.Asn1.EdEC;
using Org.BouncyCastle.Asn1.GM;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Ocsp;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Rosstandart;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Collections;
using Org.BouncyCastle.Utilities.Date;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Tls
{
    partial class TlsUtilities
    {

        /// <summary>Write an unsigned 8-bit value to a stream, a buffer or a span.</summary>
        /// <param name="i">The value.</param>
        /// <param name="buf">The buffer to write to.</param>
        public static void WriteUint8(int i, Span<byte> buf)
        {
            buf[0] = (byte)i;
        }

        /// <summary>Write an unsigned 16-bit value in network byte order to a stream, a buffer or a span.</summary>
        /// <param name="i">The value.</param>
        /// <param name="buf">The buffer to write to.</param>
        public static void WriteUint16(int i, Span<byte> buf)
        {
            buf[0] = (byte)(i >> 8);
            buf[1] = (byte)i;
        }

        /// <summary>Write data to a stream or buffer, prefixed with an 8-bit length.</summary>
        /// <param name="data">The data to write.</param>
        /// <param name="buf">The span to write to.</param>
        public static void WriteOpaque8(ReadOnlySpan<byte> data, Span<byte> buf)
        {
            CheckUint8(data.Length);
            WriteUint8(data.Length, buf);
            data.CopyTo(buf[1..]);
        }

        /// <summary>Read an unsigned 8-bit value from a stream, a buffer or a span.</summary>
        /// <param name="buffer">The span to read from.</param>
        /// <returns>The value.</returns>
        /// <exception cref="IndexOutOfRangeException"><paramref name="buffer"/> is too short.</exception>
        public static short ReadUint8(ReadOnlySpan<byte> buffer)
        {
            return (short)buffer[0];
        }

        /// <summary>Read an unsigned 16-bit value in network byte order from a stream, a buffer or a span.</summary>
        /// <param name="buffer">The span to read from.</param>
        /// <returns>The value.</returns>
        /// <exception cref="IndexOutOfRangeException"><paramref name="buffer"/> is too short.</exception>
        public static int ReadUint16(ReadOnlySpan<byte> buffer)
        {
            int n = buffer[0] << 8;
            n |= buffer[1];
            return n;
        }

        /// <summary>Fill a buffer completely from a stream.</summary>
        /// <param name="buf">The buffer to fill.</param>
        /// <param name="input">The stream to read from.</param>
        /// <exception cref="EndOfStreamException">The stream ended before the buffer was filled.</exception>
        public static void ReadFully(Span<byte> buf, Stream input)
        {
            int length = buf.Length;
            if (length > 0 && length != Streams.ReadFully(input, buf))
                throw new EndOfStreamException();
        }

        /// <summary>Read an object from a BER encoding.</summary>
        /// <param name="berEncoding">The BER encoding.</param>
        /// <param name="optionalConstructor">A function to construct the object from the ASN.1 element.</param>
        /// <returns>The object.</returns>
        /// <exception cref="TlsFatalAlert">The encoding is not valid.</exception>
        public static T ReadBerEncoding<T>(byte[] berEncoding, Func<Asn1Encodable, T> optionalConstructor)
            where T : Asn1Encodable
        {
            var asn1Object = ReadAsn1Object(berEncoding);
            return optionalConstructor(asn1Object) ?? throw new TlsFatalAlert(AlertDescription.decode_error);
        }

        /// <summary>Read an object from a DER encoding, checking that it re-encodes to the same bytes.</summary>
        /// <param name="derEncoding">The DER encoding.</param>
        /// <param name="optionalConstructor">A function to construct the object from the ASN.1 element.</param>
        /// <returns>The object.</returns>
        /// <exception cref="TlsFatalAlert">The encoding is not a valid DER encoding.</exception>
        public static T ReadDerEncoding<T>(byte[] derEncoding, Func<Asn1Encodable, T> optionalConstructor)
            where T : Asn1Encodable
        {
            T t = ReadBerEncoding(derEncoding, optionalConstructor);
            RequireDerEncoding(t, derEncoding);
            return t;
        }

        /// <summary>Add an item to a list that is treated as a set, if it is not already present.</summary>
        /// <param name="s">The list.</param>
        /// <param name="i">The item.</param>
        /// <returns>true if the item was added, false if it was already present.</returns>
        public static bool AddToSet<T>(IList<T> s, T i)
        {
            bool result = !s.Contains(i);
            if (result)
            {
                s.Add(i);
            }
            return result;
        }

        /// <summary>Get the data of an extension from a table of extensions.</summary>
        /// <param name="extensions">The table, or null.</param>
        /// <param name="extensionType">The extension type.</param>
        /// <returns>The extension data, or null if the extension is not present.</returns>
        public static byte[] GetExtensionData(IDictionary<int, byte[]> extensions, int extensionType)
        {
            if (extensions == null || !extensions.TryGetValue(extensionType, out var extensionData))
                return null;

            return extensionData;
        }

        public static bool HasExtension(IDictionary<int, byte[]> extensions, int extensionType) =>
             extensions != null && extensions.ContainsKey(extensionType);

        /// <summary>Check that an extension, if present, has empty data.</summary>
        /// <param name="extensions">The table, or null.</param>
        /// <param name="extensionType">The extension type.</param>
        /// <param name="alertDescription">The alert to raise if the data is not empty.</param>
        /// <returns>true if the extension is present with empty data, false if it is absent.</returns>
        /// <exception cref="TlsFatalAlert">The extension is present with data.</exception>
        public static bool HasExpectedEmptyExtensionData(IDictionary<int, byte[]> extensions, int extensionType,
            short alertDescription)
        {
            byte[] extension_data = GetExtensionData(extensions, extensionType);
            if (extension_data == null)
                return false;

            if (extension_data.Length != 0)
                throw new TlsFatalAlert(alertDescription);

            return true;
        }

        /// <summary>Determine whether an array, string or list is null or empty.</summary>
        /// <param name="array">The array.</param>
        /// <returns>true if it is null or empty, false otherwise.</returns>
        public static bool IsNullOrEmpty<T>(T[] array) => null == array || array.Length < 1;

        /// <summary>Determine whether an array, string or list is null or empty.</summary>
        /// <param name="v">The list.</param>
        /// <returns>true if it is null or empty, false otherwise.</returns>
        public static bool IsNullOrEmpty<T>(IList<T> v) => null == v || v.Count < 1;

        /// <summary>Create a list containing a single element.</summary>
        /// <param name="obj">The element.</param>
        /// <returns>The list.</returns>
        public static IList<T> ListOfOne<T>(T obj) => new List<T>{ obj };

        internal static byte[] GetCurrentPrfHash(ITlsHandshakeHash handshakeHash) =>
            handshakeHash.ForkPrfHash().CalculateHash();

        internal static void CheckTlsFeatures(ITlsClientContext clientContext, ITlsServerCertificate serverCertificate,
            IDictionary<int, byte[]> clientExtensions, IDictionary<int, byte[]> serverExtensions)
        {
            /*
             * RFC 7633 4.3.3. A client MUST treat a certificate with a TLS feature extension as an
             * invalid certificate if the features offered by the server do not contain all features
             * present in both the client's ClientHello message and the TLS feature extension.
             */

            var certificate = serverCertificate.Certificate;
            if (certificate.IsEmpty)
                throw new TlsFatalAlert(AlertDescription.internal_error);

            CertificateEntry eeEntry = certificate.GetCertificateEntryAt(0);

            byte[] tlsFeatures = eeEntry.Certificate.GetExtension(ITlsObjectIdentifiers.id_pe_tlsfeature);
            if (tlsFeatures == null)
                return;

            // TODO[tls] Proper ASN.1 type class for this extension?
            Asn1Object tlsFeaturesObj = ReadAsn1Object(tlsFeatures);
            if (!(tlsFeaturesObj is Asn1Sequence tlsFeaturesSeq))
            {
                throw new TlsFatalAlert(AlertDescription.bad_certificate,
                    "Server certificate has invalid TLS Features extension");
            }

            for (int i = 0; i < tlsFeaturesSeq.Count; ++i)
            {
                if (!(tlsFeaturesSeq[i] is DerInteger))
                {
                    throw new TlsFatalAlert(AlertDescription.bad_certificate,
                        "Server certificate has invalid TLS Features extension");
                }
            }

            RequireDerEncoding(tlsFeaturesSeq, tlsFeatures);

            bool isTlsV13 = IsTlsV13(clientContext);
            bool mustStaple = false;
            var eeExtensions = eeEntry.Extensions;

            foreach (var tlsFeature in tlsFeaturesSeq)
            {
                if (!((DerInteger)tlsFeature).TryGetIntValueExact(out int extensionType) ||
                    !IsValidUint16(extensionType))
                {
                    // Feature has invalid value - couldn't legally appear in ClientHello extensions
                    continue;
                }

                if (!HasExtension(clientExtensions, extensionType))
                {
                    // Feature only in force if actually in ClientHello extensions
                    continue;
                }

                if (isTlsV13 && ExtensionType.IsRecognized(extensionType))
                {
                    if (!IsPermittedExtensionType13(HandshakeType.client_hello, extensionType))
                    {
                        // Feature not in force if extension not relevant to negotiated version
                        continue;
                    }

                    // Note that no stapling extensions are skipped here
                    if (IsPermittedExtensionType13(HandshakeType.server_hello, extensionType))
                    {
                        // Feature not checked for TLS 1.3 ServerHello extensions - existing permitted extensions are
                        // either not relevant to server certificate authentication, or always added. Revisit this if
                        // one that is relevant becomes permitted there (e.g. tls_cert_with_extern_psk, RFC 8773).
                        continue;
                    }
                }

                // We now consider the feature requirement to be "in force" - check it's satisfied

                if (ExtensionType.status_request == extensionType || ExtensionType.status_request_v2 == extensionType)
                {
                    mustStaple = true;
                }

                if (HasExtension(serverExtensions, extensionType))
                {
                    // Feature satisfied by the ServerHello extensions (EncryptedExtensions in TLS 1.3)
                    continue;
                }

                if (HasExtension(eeExtensions, extensionType))
                {
                    // Feature satisfied by the CertificateEntry extensions (only in TLS 1.3+)
                    continue;
                }

                throw new TlsFatalAlert(AlertDescription.certificate_unknown,
                    "Server extensions missing TLS Feature " + ExtensionType.GetText(extensionType));
            }

            if (mustStaple)
            {
                var certificateStatus = serverCertificate.CertificateStatus;
                if (certificateStatus == null || !certificateStatus.HasLeafResponse())
                {
                    throw new TlsFatalAlert(AlertDescription.certificate_unknown,
                        "Server failed TLS Feature 'Must-Staple'");
                }
            }
        }

        /// <summary>Determine whether a socket exception was caused by a timeout.</summary>
        /// <param name="e">The exception.</param>
        /// <returns>true if the exception indicates a timeout, false otherwise.</returns>
        public static bool IsTimeout(SocketException e) => SocketError.TimedOut == e.SocketErrorCode;

        // TODO[api] Not needed once GetHandshakeResendTimeMillis() has been added to TlsPeer
        internal static int GetHandshakeResendTimeMillis(ITlsPeer tlsPeer)
        {
            if (tlsPeer is AbstractTlsPeer abstractTlsPeer)
                return abstractTlsPeer.GetHandshakeResendTimeMillis();

            return 1000;
        }

        /// <summary>Get the status of the certificate at an index of the certificate chain of a server.</summary>
        /// <param name="tlsServerCertificate">The server certificate.</param>
        /// <param name="index">The index in the chain.</param>
        /// <returns>The status, or null if there is none.</returns>
        // TODO[api] Not needed once GetCertificateStatusAt() has been added to TlsServerCertificate
        public static CertificateStatus GetCertificateStatusAt(ITlsServerCertificate tlsServerCertificate, int index)
        {
            if (tlsServerCertificate is TlsServerCertificateImpl tlsServerCertificateImpl)
                return tlsServerCertificateImpl.GetCertificateStatusAt(index);

            return null;
        }
    }
}
