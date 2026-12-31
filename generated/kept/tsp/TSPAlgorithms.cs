using System;
using System.Collections.Generic;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.CryptoPro;
using Org.BouncyCastle.Asn1.GM;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Rosstandart;
using Org.BouncyCastle.Asn1.TeleTrust;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Tsp
{
    /// <summary>Recognised hash algorithms for the time stamp protocol.</summary>
    /// <remarks>Each field holds the dotted-decimal object identifier of the digest algorithm.</remarks>
    public static class TspAlgorithms
    {
        // TODO[api] Change all these to OIDs

        /// <summary>Object identifier of the MD5 digest algorithm.</summary>
        public static readonly string Md5 = IPkcsObjectIdentifiers.Md5.Id;

        /// <summary>Object identifier of the SHA-1 digest algorithm.</summary>
        public static readonly string Sha1 = IOiwObjectIdentifiers.IdSha1.Id;

        /// <summary>Object identifier of the SHA-224 digest algorithm.</summary>
        public static readonly string Sha224 = INistObjectIdentifiers.IdSha224.Id;
        /// <summary>Object identifier of the SHA-256 digest algorithm.</summary>
        public static readonly string Sha256 = INistObjectIdentifiers.IdSha256.Id;
        /// <summary>Object identifier of the SHA-384 digest algorithm.</summary>
        public static readonly string Sha384 = INistObjectIdentifiers.IdSha384.Id;
        /// <summary>Object identifier of the SHA-512 digest algorithm.</summary>
        public static readonly string Sha512 = INistObjectIdentifiers.IdSha512.Id;

        /// <summary>Object identifier of the SHA3-224 digest algorithm.</summary>
        public static readonly string Sha3_224 = INistObjectIdentifiers.IdSha3_224.Id;
        /// <summary>Object identifier of the SHA3-256 digest algorithm.</summary>
        public static readonly string Sha3_256 = INistObjectIdentifiers.IdSha3_256.Id;
        /// <summary>Object identifier of the SHA3-384 digest algorithm.</summary>
        public static readonly string Sha3_384 = INistObjectIdentifiers.IdSha3_384.Id;
        /// <summary>Object identifier of the SHA3-512 digest algorithm.</summary>
        public static readonly string Sha3_512 = INistObjectIdentifiers.IdSha3_512.Id;

        /// <summary>Object identifier of the RIPEMD-128 digest algorithm.</summary>
        public static readonly string RipeMD128 = ITeleTrusTObjectIdentifiers.RipeMD128.Id;
        /// <summary>Object identifier of the RIPEMD-160 digest algorithm.</summary>
        public static readonly string RipeMD160 = ITeleTrusTObjectIdentifiers.RipeMD160.Id;
        /// <summary>Object identifier of the RIPEMD-256 digest algorithm.</summary>
        public static readonly string RipeMD256 = ITeleTrusTObjectIdentifiers.RipeMD256.Id;

        /// <summary>Object identifier of the GOST R 34.11-94 digest algorithm.</summary>
        public static readonly string Gost3411 = ICryptoProObjectIdentifiers.GostR3411.Id;
        /// <summary>Object identifier of the GOST R 34.11-2012 (256-bit) digest algorithm.</summary>
        public static readonly string Gost3411_2012_256 = IRosstandartObjectIdentifiers.id_tc26_gost_3411_12_256.Id;
        /// <summary>Object identifier of the GOST R 34.11-2012 (512-bit) digest algorithm.</summary>
        public static readonly string Gost3411_2012_512 = IRosstandartObjectIdentifiers.id_tc26_gost_3411_12_512.Id;

        /// <summary>Object identifier of the SM3 digest algorithm.</summary>
        public static readonly string Sm3 = IGMObjectIdentifiers.sm3.Id;

        /// <summary>
        /// Hash algorithms accepted for a message imprint by default (unmodifiable).
        /// </summary>
        public static readonly IList<string> Allowed = CollectionUtilities.ReadOnly(new List<string>()
        {
            Sm3, Gost3411, Gost3411_2012_256, Gost3411_2012_512, Sha1, Sha224, Sha256, Sha384, Sha512, Sha3_224,
            Sha3_256, Sha3_384, Sha3_512, RipeMD128, RipeMD160, RipeMD256,
        });

        /// <summary>
        /// <see cref="Allowed"/> plus MD5, for processing legacy requests and tokens (unmodifiable).
        /// </summary>
        public static readonly IList<string> Legacy = CollectionUtilities.ReadOnly(new List<string>()
        {
            Sm3, Gost3411, Gost3411_2012_256, Gost3411_2012_512, Md5, Sha1, Sha224, Sha256, Sha384, Sha512, Sha3_224,
            Sha3_256, Sha3_384, Sha3_512, RipeMD128, RipeMD160, RipeMD256,
        });

        /// <summary>
        /// The <see cref="Allowed"/> algorithms, as an <see cref="ISet{T}">ISet&lt;DerObjectIdentifier&gt;</see>.
        /// </summary>
        public static readonly ISet<DerObjectIdentifier> AllowedSet = CollectionUtilities.ReadOnly(
            new HashSet<DerObjectIdentifier>()
            {
                IGMObjectIdentifiers.sm3,
                ICryptoProObjectIdentifiers.GostR3411,
                IRosstandartObjectIdentifiers.id_tc26_gost_3411_12_256,
                IRosstandartObjectIdentifiers.id_tc26_gost_3411_12_512,
                IOiwObjectIdentifiers.IdSha1,
                INistObjectIdentifiers.IdSha224,
                INistObjectIdentifiers.IdSha256,
                INistObjectIdentifiers.IdSha384,
                INistObjectIdentifiers.IdSha512,
                INistObjectIdentifiers.IdSha3_224,
                INistObjectIdentifiers.IdSha3_256,
                INistObjectIdentifiers.IdSha3_384,
                INistObjectIdentifiers.IdSha3_512,
                ITeleTrusTObjectIdentifiers.RipeMD128,
                ITeleTrusTObjectIdentifiers.RipeMD160,
                ITeleTrusTObjectIdentifiers.RipeMD256,
            });

        /// <summary>
        /// The <see cref="Legacy"/> algorithms, as an <see cref="ISet{T}">ISet&lt;DerObjectIdentifier&gt;</see>.
        /// </summary>
        public static readonly ISet<DerObjectIdentifier> LegacySet = CollectionUtilities.ReadOnly(
            new HashSet<DerObjectIdentifier>()
            {
                IGMObjectIdentifiers.sm3,
                ICryptoProObjectIdentifiers.GostR3411,
                IRosstandartObjectIdentifiers.id_tc26_gost_3411_12_256,
                IRosstandartObjectIdentifiers.id_tc26_gost_3411_12_512,
                IPkcsObjectIdentifiers.Md5,
                IOiwObjectIdentifiers.IdSha1,
                INistObjectIdentifiers.IdSha224,
                INistObjectIdentifiers.IdSha256,
                INistObjectIdentifiers.IdSha384,
                INistObjectIdentifiers.IdSha512,
                INistObjectIdentifiers.IdSha3_224,
                INistObjectIdentifiers.IdSha3_256,
                INistObjectIdentifiers.IdSha3_384,
                INistObjectIdentifiers.IdSha3_512,
                ITeleTrusTObjectIdentifiers.RipeMD128,
                ITeleTrusTObjectIdentifiers.RipeMD160,
                ITeleTrusTObjectIdentifiers.RipeMD256,
            });
    }
}
