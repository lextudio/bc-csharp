using System;
using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Bsi;
using Org.BouncyCastle.Asn1.CryptoPro;
using Org.BouncyCastle.Asn1.EdEC;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Rosstandart;
using Org.BouncyCastle.Asn1.TeleTrust;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.X509;

namespace Org.BouncyCastle.Pkcs
{
    /// <summary>A PKCS#10 certification request, with support for creating and verifying requests.</summary>
    /// <remarks>
    /// The ASN.1 structure is described in RFC 2986 and
    /// <see href="http://www.rsasecurity.com/rsalabs/node.asp?id=2132"/>:
    /// <code>
    /// CertificationRequest ::= Sequence {
    ///   certificationRequestInfo  CertificationRequestInfo,
    ///   signatureAlgorithm        AlgorithmIdentifier{{ SignatureAlgorithms }},
    ///   signature                 BIT STRING
    /// }
    ///
    /// CertificationRequestInfo ::= Sequence {
    ///   version             Integer { v1(0) } (v1,...),
    ///   subject             Name,
    ///   subjectPKInfo   SubjectPublicKeyInfo{{ PKInfoAlgorithms }},
    ///   attributes          [0] Attributes{{ CRIAttributes }}
    ///  }
    ///
    ///  Attributes { ATTRIBUTE:IOSet } ::= Set OF Attr{{ IOSet }}
    ///
    ///  Attr { ATTRIBUTE:IOSet } ::= Sequence {
    ///    type    ATTRIBUTE.&amp;id({IOSet}),
    ///    values  Set SIZE(1..MAX) OF ATTRIBUTE.&amp;Type({IOSet}{\@type})
    ///  }
    /// </code>
    /// </remarks>
    public class Pkcs10CertificationRequest
        : CertificationRequest
    {
        internal static readonly Dictionary<string, DerObjectIdentifier> m_algorithms =
            new Dictionary<string, DerObjectIdentifier>(StringComparer.OrdinalIgnoreCase);
        internal static readonly Dictionary<string, Asn1Encodable> m_exParams =
            new Dictionary<string, Asn1Encodable>(StringComparer.OrdinalIgnoreCase);
        internal static readonly Dictionary<DerObjectIdentifier, string> m_keyAlgorithms =
            new Dictionary<DerObjectIdentifier, string>();
        //internal static readonly Dictionary<DerObjectIdentifier, string> m_oids =
        //    new Dictionary<DerObjectIdentifier, string>();
        internal static readonly HashSet<DerObjectIdentifier> m_noParams = new HashSet<DerObjectIdentifier>();

        static Pkcs10CertificationRequest()
        {
            m_algorithms.Add("MD2WITHRSAENCRYPTION", IPkcsObjectIdentifiers.MD2WithRsaEncryption);
            m_algorithms.Add("MD2WITHRSA", IPkcsObjectIdentifiers.MD2WithRsaEncryption);
            m_algorithms.Add("MD5WITHRSAENCRYPTION", IPkcsObjectIdentifiers.MD5WithRsaEncryption);
            m_algorithms.Add("MD5WITHRSA", IPkcsObjectIdentifiers.MD5WithRsaEncryption);
            m_algorithms.Add("RSAWITHMD5", IPkcsObjectIdentifiers.MD5WithRsaEncryption);
            m_algorithms.Add("SHA1WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha1WithRsaEncryption);
            m_algorithms.Add("SHA-1WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha1WithRsaEncryption);
            m_algorithms.Add("SHA1WITHRSA", IPkcsObjectIdentifiers.Sha1WithRsaEncryption);
            m_algorithms.Add("SHA-1WITHRSA", IPkcsObjectIdentifiers.Sha1WithRsaEncryption);
            m_algorithms.Add("SHA224WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha224WithRsaEncryption);
            m_algorithms.Add("SHA-224WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha224WithRsaEncryption);
            m_algorithms.Add("SHA224WITHRSA", IPkcsObjectIdentifiers.Sha224WithRsaEncryption);
            m_algorithms.Add("SHA-224WITHRSA", IPkcsObjectIdentifiers.Sha224WithRsaEncryption);
            m_algorithms.Add("SHA256WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha256WithRsaEncryption);
            m_algorithms.Add("SHA-256WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha256WithRsaEncryption);
            m_algorithms.Add("SHA256WITHRSA", IPkcsObjectIdentifiers.Sha256WithRsaEncryption);
            m_algorithms.Add("SHA-256WITHRSA", IPkcsObjectIdentifiers.Sha256WithRsaEncryption);
            m_algorithms.Add("SHA384WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha384WithRsaEncryption);
            m_algorithms.Add("SHA-384WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha384WithRsaEncryption);
            m_algorithms.Add("SHA384WITHRSA", IPkcsObjectIdentifiers.Sha384WithRsaEncryption);
            m_algorithms.Add("SHA-384WITHRSA", IPkcsObjectIdentifiers.Sha384WithRsaEncryption);
            m_algorithms.Add("SHA512WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha512WithRsaEncryption);
            m_algorithms.Add("SHA-512WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha512WithRsaEncryption);
            m_algorithms.Add("SHA512WITHRSA", IPkcsObjectIdentifiers.Sha512WithRsaEncryption);
            m_algorithms.Add("SHA-512WITHRSA", IPkcsObjectIdentifiers.Sha512WithRsaEncryption);
            m_algorithms.Add("SHA512(224)WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha512_224WithRSAEncryption);
            m_algorithms.Add("SHA-512(224)WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha512_224WithRSAEncryption);
            m_algorithms.Add("SHA512(224)WITHRSA", IPkcsObjectIdentifiers.Sha512_224WithRSAEncryption);
            m_algorithms.Add("SHA-512(224)WITHRSA", IPkcsObjectIdentifiers.Sha512_224WithRSAEncryption);
            m_algorithms.Add("SHA512(256)WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha512_256WithRSAEncryption);
            m_algorithms.Add("SHA-512(256)WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha512_256WithRSAEncryption);
            m_algorithms.Add("SHA512(256)WITHRSA", IPkcsObjectIdentifiers.Sha512_256WithRSAEncryption);
            m_algorithms.Add("SHA-512(256)WITHRSA", IPkcsObjectIdentifiers.Sha512_256WithRSAEncryption);
            m_algorithms.Add("RIPEMD128WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            m_algorithms.Add("RIPEMD160WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            m_algorithms.Add("RIPEMD256WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            m_algorithms.Add("SHA1WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            m_algorithms.Add("SHA224WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            m_algorithms.Add("SHA256WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            m_algorithms.Add("SHA384WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            m_algorithms.Add("SHA512WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            m_algorithms.Add("SHA3-224WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            m_algorithms.Add("SHA3-256WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            m_algorithms.Add("SHA3-384WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            m_algorithms.Add("SHA3-512WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            m_algorithms.Add("RSAWITHSHA1", IPkcsObjectIdentifiers.Sha1WithRsaEncryption);
            m_algorithms.Add("RIPEMD128WITHRSAENCRYPTION", ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD128);
            m_algorithms.Add("RIPEMD128WITHRSA", ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD128);
            m_algorithms.Add("RIPEMD160WITHRSAENCRYPTION", ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD160);
            m_algorithms.Add("RIPEMD160WITHRSA", ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD160);
            m_algorithms.Add("RIPEMD256WITHRSAENCRYPTION", ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD256);
            m_algorithms.Add("RIPEMD256WITHRSA", ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD256);
            m_algorithms.Add("GOST3411WITHGOST3410", ICryptoProObjectIdentifiers.GostR3411x94WithGostR3410x94);
            m_algorithms.Add("GOST3410WITHGOST3411", ICryptoProObjectIdentifiers.GostR3411x94WithGostR3410x94);
            m_algorithms.Add("GOST3411WITHECGOST3410", ICryptoProObjectIdentifiers.GostR3411x94WithGostR3410x2001);
            m_algorithms.Add("GOST3411WITHECGOST3410-2001", ICryptoProObjectIdentifiers.GostR3411x94WithGostR3410x2001);
            m_algorithms.Add("GOST3411WITHGOST3410-2001", ICryptoProObjectIdentifiers.GostR3411x94WithGostR3410x2001);
            m_algorithms.Add("GOST3411-2012-256WITHECGOST3410", IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_256);
            m_algorithms.Add("GOST3411-2012-256WITHECGOST3410-2012-256", IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_256);
            m_algorithms.Add("GOST3411-2012-512WITHECGOST3410", IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_512);
            m_algorithms.Add("GOST3411-2012-512WITHECGOST3410-2012-512", IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_512);

            m_algorithms.Add("SHA1WITHDSA", IX9ObjectIdentifiers.IdDsaWithSha1);
            m_algorithms.Add("DSAWITHSHA1", IX9ObjectIdentifiers.IdDsaWithSha1);
            m_algorithms.Add("SHA224WITHDSA", INistObjectIdentifiers.DsaWithSha224);
            m_algorithms.Add("SHA256WITHDSA", INistObjectIdentifiers.DsaWithSha256);
            m_algorithms.Add("SHA384WITHDSA", INistObjectIdentifiers.DsaWithSha384);
            m_algorithms.Add("SHA512WITHDSA", INistObjectIdentifiers.DsaWithSha512);

            m_algorithms.Add("SHA3-224WITHDSA", INistObjectIdentifiers.IdDsaWithSha3_224);
            m_algorithms.Add("SHA3-256WITHDSA", INistObjectIdentifiers.IdDsaWithSha3_256);
            m_algorithms.Add("SHA3-384WITHDSA", INistObjectIdentifiers.IdDsaWithSha3_384);
            m_algorithms.Add("SHA3-512WITHDSA", INistObjectIdentifiers.IdDsaWithSha3_512);

            m_algorithms.Add("SHA1WITHECDSA", IX9ObjectIdentifiers.ECDsaWithSha1);
            m_algorithms.Add("ECDSAWITHSHA1", IX9ObjectIdentifiers.ECDsaWithSha1);
            m_algorithms.Add("SHA224WITHECDSA", IX9ObjectIdentifiers.ECDsaWithSha224);
            m_algorithms.Add("SHA256WITHECDSA", IX9ObjectIdentifiers.ECDsaWithSha256);
            m_algorithms.Add("SHA384WITHECDSA", IX9ObjectIdentifiers.ECDsaWithSha384);
            m_algorithms.Add("SHA512WITHECDSA", IX9ObjectIdentifiers.ECDsaWithSha512);

            m_algorithms.Add("SHA3-224WITHECDSA", INistObjectIdentifiers.IdEcdsaWithSha3_224);
            m_algorithms.Add("SHA3-256WITHECDSA", INistObjectIdentifiers.IdEcdsaWithSha3_256);
            m_algorithms.Add("SHA3-384WITHECDSA", INistObjectIdentifiers.IdEcdsaWithSha3_384);
            m_algorithms.Add("SHA3-512WITHECDSA", INistObjectIdentifiers.IdEcdsaWithSha3_512);

            m_algorithms.Add("SHA1WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_SHA1);
            m_algorithms.Add("SHA224WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_SHA224);
            m_algorithms.Add("SHA256WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_SHA256);
            m_algorithms.Add("SHA384WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_SHA384);
            m_algorithms.Add("SHA512WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_SHA512);
            m_algorithms.Add("RIPEMD160WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_RIPEMD160);

            m_algorithms.Add("SHA3-224WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_SHA3_224);
            m_algorithms.Add("SHA3-256WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_SHA3_256);
            m_algorithms.Add("SHA3-384WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_SHA3_384);
            m_algorithms.Add("SHA3-512WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_SHA3_512);

            m_algorithms.Add("Ed25519", IEdECObjectIdentifiers.id_Ed25519);
            m_algorithms.Add("Ed448", IEdECObjectIdentifiers.id_Ed448);

            //
            // reverse mappings
            //
            //m_oids.Add(PkcsObjectIdentifiers.Sha1WithRsaEncryption, "SHA1WITHRSA");
            //m_oids.Add(PkcsObjectIdentifiers.Sha224WithRsaEncryption, "SHA224WITHRSA");
            //m_oids.Add(PkcsObjectIdentifiers.Sha256WithRsaEncryption, "SHA256WITHRSA");
            //m_oids.Add(PkcsObjectIdentifiers.Sha384WithRsaEncryption, "SHA384WITHRSA");
            //m_oids.Add(PkcsObjectIdentifiers.Sha512WithRsaEncryption, "SHA512WITHRSA");
            //m_oids.Add(PkcsObjectIdentifiers.Sha512_224WithRSAEncryption, "SHA512(224)WITHRSA");
            //m_oids.Add(PkcsObjectIdentifiers.Sha512_256WithRSAEncryption, "SHA512(256)WITHRSA");
            //m_oids.Add(CryptoProObjectIdentifiers.GostR3411x94WithGostR3410x94, "GOST3411WITHGOST3410");
            //m_oids.Add(CryptoProObjectIdentifiers.GostR3411x94WithGostR3410x2001, "GOST3411WITHECGOST3410");

            //m_oids.Add(PkcsObjectIdentifiers.MD5WithRsaEncryption, "MD5WITHRSA");
            //m_oids.Add(PkcsObjectIdentifiers.MD2WithRsaEncryption, "MD2WITHRSA");
            //m_oids.Add(X9ObjectIdentifiers.IdDsaWithSha1, "SHA1WITHDSA");
            //m_oids.Add(X9ObjectIdentifiers.ECDsaWithSha1, "SHA1WITHECDSA");
            //m_oids.Add(X9ObjectIdentifiers.ECDsaWithSha224, "SHA224WITHECDSA");
            //m_oids.Add(X9ObjectIdentifiers.ECDsaWithSha256, "SHA256WITHECDSA");
            //m_oids.Add(X9ObjectIdentifiers.ECDsaWithSha384, "SHA384WITHECDSA");
            //m_oids.Add(X9ObjectIdentifiers.ECDsaWithSha512, "SHA512WITHECDSA");
            //m_oids.Add(OiwObjectIdentifiers.MD5WithRsa, "MD5WITHRSA");
            //m_oids.Add(OiwObjectIdentifiers.Sha1WithRsa, "SHA1WITHRSA");
            //m_oids.Add(OiwObjectIdentifiers.DsaWithSha1, "SHA1WITHDSA");
            //m_oids.Add(NistObjectIdentifiers.DsaWithSha224, "SHA224WITHDSA");
            //m_oids.Add(NistObjectIdentifiers.DsaWithSha256, "SHA256WITHDSA");

            //m_oids.Add(EdECObjectIdentifiers.id_Ed25519, "Ed25519");
            //m_oids.Add(EdECObjectIdentifiers.id_Ed448, "Ed448");

            //
            // key types
            //
            m_keyAlgorithms.Add(IPkcsObjectIdentifiers.RsaEncryption, "RSA");
            m_keyAlgorithms.Add(IX9ObjectIdentifiers.IdDsa, "DSA");

            //
            // According to RFC 3279, the ASN.1 encoding SHALL (id-dsa-with-sha1) or MUST (ecdsa-with-SHA*) omit the parameters field.
            // The parameters field SHALL be NULL for RSA based signature algorithms.
            //

            m_noParams.Add(IX9ObjectIdentifiers.IdDsaWithSha1);
            m_noParams.Add(IOiwObjectIdentifiers.DsaWithSha1);
            m_noParams.Add(INistObjectIdentifiers.DsaWithSha224);
            m_noParams.Add(INistObjectIdentifiers.DsaWithSha256);
            m_noParams.Add(INistObjectIdentifiers.DsaWithSha384);
            m_noParams.Add(INistObjectIdentifiers.DsaWithSha512);

            m_noParams.Add(INistObjectIdentifiers.IdDsaWithSha3_224);
            m_noParams.Add(INistObjectIdentifiers.IdDsaWithSha3_256);
            m_noParams.Add(INistObjectIdentifiers.IdDsaWithSha3_384);
            m_noParams.Add(INistObjectIdentifiers.IdDsaWithSha3_512);

            m_noParams.Add(IX9ObjectIdentifiers.ECDsaWithSha1);
            m_noParams.Add(IX9ObjectIdentifiers.ECDsaWithSha224);
            m_noParams.Add(IX9ObjectIdentifiers.ECDsaWithSha256);
            m_noParams.Add(IX9ObjectIdentifiers.ECDsaWithSha384);
            m_noParams.Add(IX9ObjectIdentifiers.ECDsaWithSha512);

            m_noParams.Add(INistObjectIdentifiers.IdEcdsaWithSha3_224);
            m_noParams.Add(INistObjectIdentifiers.IdEcdsaWithSha3_256);
            m_noParams.Add(INistObjectIdentifiers.IdEcdsaWithSha3_384);
            m_noParams.Add(INistObjectIdentifiers.IdEcdsaWithSha3_512);

            m_noParams.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA1);
            m_noParams.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA224);
            m_noParams.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA256);
            m_noParams.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA384);
            m_noParams.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA512);

            m_noParams.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA3_224);
            m_noParams.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA3_256);
            m_noParams.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA3_384);
            m_noParams.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA3_512);

            //
            // RFC 4491
            //
            m_noParams.Add(ICryptoProObjectIdentifiers.GostR3411x94WithGostR3410x94);
            m_noParams.Add(ICryptoProObjectIdentifiers.GostR3411x94WithGostR3410x2001);

            //
            // RFC 8410
            //
            m_noParams.Add(IEdECObjectIdentifiers.id_Ed25519);
            m_noParams.Add(IEdECObjectIdentifiers.id_Ed448);

            //
            // explicit params
            //
            var ripeMD128AlgID = new AlgorithmIdentifier(ITeleTrusTObjectIdentifiers.RipeMD128, DerNull.Instance);
            m_exParams.Add("RIPEMD128WITHRSAANDMGF1", CreatePssParams(ripeMD128AlgID, 16));

            var ripeMD160AlgID = new AlgorithmIdentifier(ITeleTrusTObjectIdentifiers.RipeMD160, DerNull.Instance);
            m_exParams.Add("RIPEMD160WITHRSAANDMGF1", CreatePssParams(ripeMD160AlgID, 20));

            var ripeMD256AlgID = new AlgorithmIdentifier(ITeleTrusTObjectIdentifiers.RipeMD256, DerNull.Instance);
            m_exParams.Add("RIPEMD256WITHRSAANDMGF1", CreatePssParams(ripeMD256AlgID, 32));

            var sha1AlgID = new AlgorithmIdentifier(IOiwObjectIdentifiers.IdSha1, DerNull.Instance);
            m_exParams.Add("SHA1WITHRSAANDMGF1", CreatePssParams(sha1AlgID, 20));

            var sha224AlgID = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha224, DerNull.Instance);
            m_exParams.Add("SHA224WITHRSAANDMGF1", CreatePssParams(sha224AlgID, 28));

            var sha256AlgID = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha256, DerNull.Instance);
            m_exParams.Add("SHA256WITHRSAANDMGF1", CreatePssParams(sha256AlgID, 32));

            var sha384AlgID = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha384, DerNull.Instance);
            m_exParams.Add("SHA384WITHRSAANDMGF1", CreatePssParams(sha384AlgID, 48));

            var sha512AlgID = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha512, DerNull.Instance);
            m_exParams.Add("SHA512WITHRSAANDMGF1", CreatePssParams(sha512AlgID, 64));

            var sha3_224AlgID = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha3_224, DerNull.Instance);
            m_exParams.Add("SHA3-224WITHRSAANDMGF1", CreatePssParams(sha3_224AlgID, 28));

            var sha3_256AlgID = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha3_256, DerNull.Instance);
            m_exParams.Add("SHA3-256WITHRSAANDMGF1", CreatePssParams(sha3_256AlgID, 32));

            var sha3_384AlgID = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha3_384, DerNull.Instance);
            m_exParams.Add("SHA3-384WITHRSAANDMGF1", CreatePssParams(sha3_384AlgID, 48));

            var sha3_512AlgID = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha3_512, DerNull.Instance);
            m_exParams.Add("SHA3-512WITHRSAANDMGF1", CreatePssParams(sha3_512AlgID, 64));
        }

        private static RsassaPssParameters CreatePssParams(AlgorithmIdentifier digAlgID, int saltSize)
        {
            return new RsassaPssParameters(
                digAlgID,
                new AlgorithmIdentifier(IPkcsObjectIdentifiers.IdMgf1, digAlgID),
                DerInteger.ValueOf(saltSize),
                RsassaPssParameters.DefaultTrailerField);
        }

        /// <summary>Default constructor for subclasses.</summary>
        protected Pkcs10CertificationRequest()
        {
        }

        /// <summary>Parse a request from its encoding.</summary>
        /// <param name="encoded">The encoded request.</param>
        public Pkcs10CertificationRequest(byte[] encoded)
            : base(Asn1Sequence.GetInstance(encoded))
        {
        }

        /// <summary>Create a request from an ASN.1 sequence.</summary>
        /// <param name="seq">The CertificationRequest sequence.</param>
        public Pkcs10CertificationRequest(Asn1Sequence seq)
            : base(seq)
        {
        }

        /// <summary>Parse a request from a stream containing its encoding.</summary>
        /// <param name="input">The stream to read from.</param>
        public Pkcs10CertificationRequest(Stream input)
            : base((Asn1Sequence)Asn1Object.FromStream(input))
        {
        }

        /// <summary>
        /// Instantiate a Pkcs10CertificationRequest object with the necessary credentials.
        /// </summary>
        ///<param name="signatureAlgorithm">Name of Sig Alg.</param>
        /// <param name="subject">X509Name of subject eg OU="My unit." O="My Organisatioin" C="au" </param>
        /// <param name="publicKey">Public key to be included in cert request.</param>
        /// <param name="attributes">Asn1Set of Attributes.</param>
        /// <param name="signingKey">
        /// Matching private key for nominated (above) public key to be used to sign the request.
        /// </param>
        public Pkcs10CertificationRequest(
            string signatureAlgorithm,
            X509Name subject,
            AsymmetricKeyParameter publicKey,
            Asn1Set attributes,
            AsymmetricKeyParameter signingKey)
            : this(new Asn1SignatureFactory(signatureAlgorithm, signingKey), subject, publicKey, attributes)
        {
        }

        /// <summary>
        /// Instantiate a Pkcs10CertificationRequest object with the necessary credentials.
        /// </summary>
        ///<param name="signatureAlgorithm">Name of Sig Alg.</param>
        /// <param name="subject">X509Name of subject eg OU="My unit." O="My Organisatioin" C="au" </param>
        /// <param name="pubInfo">SubjectPublicKeyInfo to be included in cert request.</param>
        /// <param name="attributes">Asn1Set of Attributes.</param>
        /// <param name="signingKey">
        /// Matching private key for nominated (above) public key to be used to sign the request.
        /// </param>
        public Pkcs10CertificationRequest(
            string signatureAlgorithm,
            X509Name subject,
            SubjectPublicKeyInfo pubInfo,
            Asn1Set attributes,
            AsymmetricKeyParameter signingKey)
            : this(new Asn1SignatureFactory(signatureAlgorithm, signingKey), subject, pubInfo, attributes)
        {
        }

        /// <summary>
        /// Instantiate a Pkcs10CertificationRequest object with the necessary credentials.
        /// </summary>
        ///<param name="signatureFactory">The factory for signature calculators to sign the PKCS#10 request with.</param>
        /// <param name="subject">X509Name of subject eg OU="My unit." O="My Organisatioin" C="au" </param>
        /// <param name="publicKey">Public key to be included in cert request.</param>
        /// <param name="attributes">Asn1Set of Attributes.</param>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="signatureFactory"/>, <paramref name="subject"/> or <paramref name="publicKey"/> is null.
        /// </exception>
        /// <exception cref="ArgumentException"><paramref name="publicKey"/> is a private key.</exception>
        public Pkcs10CertificationRequest(
            ISignatureFactory signatureFactory,
            X509Name subject,
            AsymmetricKeyParameter publicKey,
            Asn1Set attributes)
        {
            if (signatureFactory == null)
                throw new ArgumentNullException("signatureFactory");
            if (subject == null)
                throw new ArgumentNullException("subject");
            if (publicKey == null)
                throw new ArgumentNullException("publicKey");
            if (publicKey.IsPrivate)
                throw new ArgumentException("expected public key", "publicKey");

            Init(signatureFactory, subject, publicKey, attributes);
        }

        /// <summary>
        /// Instantiate a Pkcs10CertificationRequest object with the necessary credentials.
        /// </summary>
        ///<param name="signatureFactory">The factory for signature calculators to sign the PKCS#10 request with.</param>
        /// <param name="subject">X509Name of subject eg OU="My unit." O="My Organisatioin" C="au" </param>
        /// <param name="pubInfo">SubjectPublicKeyInfo to be included in cert request.</param>
        /// <param name="attributes">Asn1Set of Attributes.</param>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="signatureFactory"/>, <paramref name="subject"/> or <paramref name="pubInfo"/> is null.
        /// </exception>
        public Pkcs10CertificationRequest(
            ISignatureFactory signatureFactory,
            X509Name subject,
            SubjectPublicKeyInfo pubInfo,
            Asn1Set attributes)
        {
            if (signatureFactory == null)
                throw new ArgumentNullException("signatureFactory");
            if (subject == null)
                throw new ArgumentNullException("subject");
            if (pubInfo == null)
                throw new ArgumentNullException("pubInfo");

            Init(signatureFactory, subject, pubInfo, attributes);
        }

        private void Init(ISignatureFactory signatureFactory, X509Name subject, AsymmetricKeyParameter publicKey,
            Asn1Set attributes)
        {
            SubjectPublicKeyInfo pubInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(publicKey);

            Init(signatureFactory, subject, pubInfo, attributes);
        }

        private void Init(ISignatureFactory signatureFactory, X509Name subject, SubjectPublicKeyInfo pubInfo,
            Asn1Set attributes)
        {
            this.sigAlgId = (AlgorithmIdentifier)signatureFactory.AlgorithmDetails;

            this.reqInfo = new CertificationRequestInfo(subject, pubInfo, attributes);

            sigBits = X509.X509Utilities.GenerateSignature(signatureFactory, reqInfo);
        }

        //        internal Pkcs10CertificationRequest(
        //        	Asn1InputStream seqStream)
        //        {
        // Asn1Sequence seq = (Asn1Sequence) seqStream.ReadObject();
        //            try
        //            {
        //                this.reqInfo = CertificationRequestInfo.GetInstance(seq[0]);
        //                this.sigAlgId = AlgorithmIdentifier.GetInstance(seq[1]);
        //                this.sigBits = (DerBitString) seq[2];
        //            }
        //            catch (Exception ex)
        //            {
        //                throw new ArgumentException("Create From Asn1Sequence: " + ex.Message);
        //            }
        //        }

        /// <summary>
        /// Get the public key.
        /// </summary>
        /// <returns>The public key.</returns>
        public AsymmetricKeyParameter GetPublicKey()
        {
            return PublicKeyFactory.CreateKey(reqInfo.SubjectPublicKeyInfo);
        }

        /// <summary>Verify the request signature using the public key in the request.</summary>
        /// <returns>true if the signature is valid.</returns>
        /// <exception cref="SignatureException">The request could not be processed.</exception>
        public bool Verify()
        {
            return Verify(this.GetPublicKey());
        }

        /// <summary>Verify the request signature using the given public key.</summary>
        /// <param name="publicKey">The public key to verify with.</param>
        /// <returns>true if the signature is valid.</returns>
        /// <exception cref="SignatureException">The request could not be processed.</exception>
        public bool Verify(
            AsymmetricKeyParameter publicKey)
        {
            return Verify(new Asn1VerifierFactoryProvider(publicKey));
        }

        /// <summary>Verify the request signature using a verifier created by the given provider.</summary>
        /// <param name="verifierProvider">The provider of verifier factories.</param>
        /// <returns>true if the signature is valid.</returns>
        /// <exception cref="SignatureException">The request could not be processed.</exception>
        public bool Verify(
            IVerifierFactoryProvider verifierProvider)
        {
            return Verify(verifierProvider.CreateVerifierFactory(sigAlgId));
        }

        /// <summary>Verify the request signature using the given verifier factory.</summary>
        /// <param name="verifier">The verifier factory.</param>
        /// <returns>true if the signature is valid.</returns>
        /// <exception cref="SignatureException">The request could not be processed.</exception>
        public bool Verify(IVerifierFactory verifier)
        {
            try
            {
                return X509.X509Utilities.VerifySignature(verifier, reqInfo, sigBits);
            }
            catch (Exception e)
            {
                throw new SignatureException("exception encoding TBS cert request", e);
            }
        }

        /// <summary>
        /// Returns X509Extensions if the Extensions Request attribute can be found and returns the extensions block.
        /// </summary>
        /// <value>X509Extensions block or null if one cannot be found.</value>
        public X509Extensions RequestedExtensions {
        	get {
	            if (reqInfo.Attributes != null)
	            {
	                foreach (Asn1Encodable item in reqInfo.Attributes)
	                {
	                    AttributePkcs attributePkcs;
	                    try
	                    {
	                        attributePkcs = AttributePkcs.GetInstance(item);
	                    }
	                    catch (ArgumentException ex)
	                    {
	                        throw new ArgumentException("encountered non PKCS attribute in extensions block", ex);
	                    }

	                    if (IPkcsObjectIdentifiers.Pkcs9AtExtensionRequest.Equals(attributePkcs.AttrType))
	                    {
	                        X509ExtensionsGenerator generator = new X509ExtensionsGenerator();

	                        var attrValues = attributePkcs.AttrValues;
	                        if (attrValues == null || attrValues.Count == 0)
	                            throw new InvalidOperationException("pkcs_9_at_extensionRequest present but has no value");

	                        Asn1Sequence extensionSequence = Asn1Sequence.GetInstance(attrValues[0]);

	                        try
	                        {
	                            foreach (Asn1Encodable seqItem in extensionSequence)
	                            {
	                                Asn1Sequence itemSeq = Asn1Sequence.GetInstance(seqItem);

	                                if (itemSeq.Count == 2)
	                                {
	                                    generator.AddExtension(DerObjectIdentifier.GetInstance(itemSeq[0]), false, Asn1OctetString.GetInstance(itemSeq[1]).GetOctets());
	                                }
	                                else if (itemSeq.Count == 3)
	                                {
	                                    bool critical = DerBoolean.GetInstance(itemSeq[1]).IsTrue;
	                                    generator.AddExtension(DerObjectIdentifier.GetInstance(itemSeq[0]), critical, Asn1OctetString.GetInstance(itemSeq[2]).GetOctets());
	                                }
	                                else
	                                {
	                                    throw new InvalidOperationException("incorrect sequence size of X509Extension got " + itemSeq.Count + " expected 2 or 3");
	                                }
	                            }
	                        }
	                        catch (ArgumentException e)
	                        {
	                            throw new InvalidOperationException("asn1 processing issue: " + e.Message, e);
	                        }

	                        return generator.Generate();
	                    }
	                }
	            }

	            return null;
	        }
        }

    }
}
