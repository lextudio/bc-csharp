using System.Collections.Generic;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.GM;
using Org.BouncyCastle.Asn1.Kisa;
using Org.BouncyCastle.Asn1.Misc;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Nsri;
using Org.BouncyCastle.Asn1.Ntt;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.Pkcs;

namespace Org.BouncyCastle.Crypto.Utilities
{
    partial class OidCatalogue
    {
        private static readonly HashSet<DerObjectIdentifier> Cbc64Algs = new HashSet<DerObjectIdentifier>();

        /// <summary>
        /// Return whether the OID identifies a CBC content-encryption algorithm with a 64-bit block size (DES,
        /// triple-DES, RC2, CAST5, IDEA).
        /// </summary>
        /// <remarks>
        /// This is a block-size predicate only: unlike the GCM / CCM / CBC-128 families, the members do not share a
        /// single parameter encoding(RC2 carries RC2CBCParameter, CAST5 carries CAST5CBCParameters, the rest an
        /// octet-string IV), so this test is for code that classifies by block size (e.g.PKCS#7 padded output length)
        /// rather than by parameter form.
        /// </remarks>
        /// <param name="algorithm">Candidate algorithm OID.</param>
        /// <returns><c>true</c> if the OID is a known 64-bit block CBC content-encryption algorithm.</returns>
        public static bool IsCbc64(DerObjectIdentifier algorithm) => Cbc64Algs.Contains(algorithm);

        /// <summary>
        /// Return whether the OID identifies the ChaCha20-Poly1305 AEAD content-encryption algorithm.
        /// </summary>
        /// <param name="algorithm">Candidate algorithm OID.</param>
        /// <returns><c>true</c> if the OID is ChaCha20-Poly1305.</returns>
        public static bool IsChaCha20Poly1305(DerObjectIdentifier algorithm) =>
            PkcsObjectIdentifiers.IdAlgAeadChaCha20Poly1305.Equals(algorithm);

        /// <summary>
        /// Return whether the OID identifies an AEAD content-encryption algorithm whose parameters are encoded as
        /// GCMParameters or CCMParameters (i.e. a GCM or CCM algorithm). ChaCha20-Poly1305, whose parameters differ, is
        /// not included here; use <see cref="IsAuthEnveloped(DerObjectIdentifier)"/> for the full set of algorithms
        /// usable with CMS AuthEnvelopedData.
        /// </summary>
        /// <param name="algorithm">Candidate algorithm OID.</param>
        /// <returns><c>true</c> if the OID is a known GCM or CCM content-encryption algorithm.</returns>
        public static bool IsAead(DerObjectIdentifier algorithm) => IsGcm(algorithm) || IsCcm(algorithm);

        /// <summary>
        /// Return whether the OID identifies a content-encryption algorithm that provides authenticated encryption and
        /// so can be used with CMS AuthEnvelopedData (RFC 5083): the GCM and CCM families plus ChaCha20-Poly1305.
        /// </summary>
        /// <param name="algorithm">Candidate algorithm OID.</param>
        /// <returns><c>true</c> if the OID is a known AEAD content-encryption algorithm.</returns>
        public static bool IsAuthEnveloped(DerObjectIdentifier algorithm) =>
            IsAead(algorithm) || IsChaCha20Poly1305(algorithm);
    }
}
