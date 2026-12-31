using System;
using System.Collections.Generic;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.BC;
using Org.BouncyCastle.Asn1.Bsi;
using Org.BouncyCastle.Asn1.CryptoPro;
using Org.BouncyCastle.Asn1.Eac;
using Org.BouncyCastle.Asn1.EdEC;
using Org.BouncyCastle.Asn1.GM;
using Org.BouncyCastle.Asn1.Iana;
using Org.BouncyCastle.Asn1.Isara;
using Org.BouncyCastle.Asn1.Misc;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Rosstandart;
using Org.BouncyCastle.Asn1.TeleTrust;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Parameters;

namespace Org.BouncyCastle.Operators.Utilities
{
    /// <summary>The default finder of signature algorithm identifiers.</summary>
    public class DefaultSignatureAlgorithmFinder
        : ISignatureAlgorithmFinder
    {
        public static readonly DefaultSignatureAlgorithmFinder Instance = new DefaultSignatureAlgorithmFinder();

        private static readonly Dictionary<string, DerObjectIdentifier> Algorithms =
            new Dictionary<string, DerObjectIdentifier>(StringComparer.OrdinalIgnoreCase);
        private static readonly HashSet<DerObjectIdentifier> NoParams = new HashSet<DerObjectIdentifier>();
        private static readonly Dictionary<string, Asn1Encodable> Parameters =
            new Dictionary<string, Asn1Encodable>(StringComparer.OrdinalIgnoreCase);
        private static readonly HashSet<DerObjectIdentifier> Pkcs15RsaEncryption = new HashSet<DerObjectIdentifier>();
        private static readonly Dictionary<DerObjectIdentifier, DerObjectIdentifier> DigestOids =
            new Dictionary<DerObjectIdentifier, DerObjectIdentifier>();

        private static void AddAlgorithm(string name, DerObjectIdentifier oid) => Algorithms.Add(name, oid);

        private static void AddAlgorithm(string name, DerObjectIdentifier oid, DerObjectIdentifier digestOid,
            bool isNoParams)
        {
            if (name == null)
                throw new ArgumentNullException(nameof(name));
            if (oid == null)
                throw new ArgumentNullException(nameof(oid));

            AddAlgorithm(name, oid);

            if (digestOid != null)
            {
                AddDigestOid(oid, digestOid);
            }
            if (isNoParams)
            {
                NoParams.Add(oid);
            }
        }

        private static void AddDigestOid(DerObjectIdentifier signatureOid, DerObjectIdentifier digestOid) =>
            DigestOids.Add(signatureOid, digestOid);

        private static void AddParameters(string algorithmName, Asn1Encodable parameters)
        {
            if (parameters == null)
                throw new ArgumentException("use 'NoParams' instead for absent parameters", nameof(parameters));

            Parameters.Add(algorithmName, parameters);
        }

        private static RsassaPssParameters CreatePssParams(AlgorithmIdentifier hashAlgID, int saltSize)
        {
            return new RsassaPssParameters(
                hashAlgID,
                new AlgorithmIdentifier(IPkcsObjectIdentifiers.IdMgf1, hashAlgID),
                DerInteger.ValueOf(saltSize),
                RsassaPssParameters.DefaultTrailerField);
        }

        static DefaultSignatureAlgorithmFinder()
        {
            /*
             * TODO[api] Remove this entry. Nothing in the library can sign or verify id-alg-composite - the
             * legacy generic composite scheme - so Find("COMPOSITE") returns an AlgorithmIdentifier for an
             * algorithm with no implementation behind it. Composite ML-DSA
             * (draft-ietf-lamps-pq-composite-sigs) is a different scheme and is registered by its own names
             * and OIDs below. Removing this now would change observable behaviour for existing callers.
             */
            AddAlgorithm("COMPOSITE", MiscObjectIdentifiers.id_alg_composite);

            AddAlgorithm("MD2WITHRSAENCRYPTION", IPkcsObjectIdentifiers.MD2WithRsaEncryption);
            AddAlgorithm("MD2WITHRSA", IPkcsObjectIdentifiers.MD2WithRsaEncryption);
            AddAlgorithm("MD5WITHRSAENCRYPTION", IPkcsObjectIdentifiers.MD5WithRsaEncryption);
            AddAlgorithm("MD5WITHRSA", IPkcsObjectIdentifiers.MD5WithRsaEncryption);
            AddAlgorithm("SHA1WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha1WithRsaEncryption);
            AddAlgorithm("SHA-1WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha1WithRsaEncryption);
            AddAlgorithm("SHA1WITHRSA", IPkcsObjectIdentifiers.Sha1WithRsaEncryption);
            AddAlgorithm("SHA-1WITHRSA", IPkcsObjectIdentifiers.Sha1WithRsaEncryption);
            AddAlgorithm("SHA224WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha224WithRsaEncryption);
            AddAlgorithm("SHA-224WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha224WithRsaEncryption);
            AddAlgorithm("SHA224WITHRSA", IPkcsObjectIdentifiers.Sha224WithRsaEncryption);
            AddAlgorithm("SHA-224WITHRSA", IPkcsObjectIdentifiers.Sha224WithRsaEncryption);
            AddAlgorithm("SHA256WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha256WithRsaEncryption);
            AddAlgorithm("SHA-256WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha256WithRsaEncryption);
            AddAlgorithm("SHA256WITHRSA", IPkcsObjectIdentifiers.Sha256WithRsaEncryption);
            AddAlgorithm("SHA-256WITHRSA", IPkcsObjectIdentifiers.Sha256WithRsaEncryption);
            AddAlgorithm("SHA384WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha384WithRsaEncryption);
            AddAlgorithm("SHA-384WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha384WithRsaEncryption);
            AddAlgorithm("SHA384WITHRSA", IPkcsObjectIdentifiers.Sha384WithRsaEncryption);
            AddAlgorithm("SHA-384WITHRSA", IPkcsObjectIdentifiers.Sha384WithRsaEncryption);
            AddAlgorithm("SHA512WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha512WithRsaEncryption);
            AddAlgorithm("SHA-512WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha512WithRsaEncryption);
            AddAlgorithm("SHA512WITHRSA", IPkcsObjectIdentifiers.Sha512WithRsaEncryption);
            AddAlgorithm("SHA-512WITHRSA", IPkcsObjectIdentifiers.Sha512WithRsaEncryption);
            AddAlgorithm("SHA512(224)WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha512_224WithRSAEncryption);
            AddAlgorithm("SHA-512(224)WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha512_224WithRSAEncryption);
            AddAlgorithm("SHA512(224)WITHRSA", IPkcsObjectIdentifiers.Sha512_224WithRSAEncryption);
            AddAlgorithm("SHA-512(224)WITHRSA", IPkcsObjectIdentifiers.Sha512_224WithRSAEncryption);
            AddAlgorithm("SHA512(256)WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha512_256WithRSAEncryption);
            AddAlgorithm("SHA-512(256)WITHRSAENCRYPTION", IPkcsObjectIdentifiers.Sha512_256WithRSAEncryption);
            AddAlgorithm("SHA512(256)WITHRSA", IPkcsObjectIdentifiers.Sha512_256WithRSAEncryption);
            AddAlgorithm("SHA-512(256)WITHRSA", IPkcsObjectIdentifiers.Sha512_256WithRSAEncryption);
            AddAlgorithm("RIPEMD128WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            AddAlgorithm("RIPEMD160WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            AddAlgorithm("RIPEMD256WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            AddAlgorithm("SHA1WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            AddAlgorithm("SHA224WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            AddAlgorithm("SHA256WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            AddAlgorithm("SHA384WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            AddAlgorithm("SHA512WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            AddAlgorithm("SHA3-224WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            AddAlgorithm("SHA3-256WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            AddAlgorithm("SHA3-384WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            AddAlgorithm("SHA3-512WITHRSAANDMGF1", IPkcsObjectIdentifiers.IdRsassaPss);
            AddAlgorithm("RIPEMD160WITHRSAENCRYPTION", ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD160);
            AddAlgorithm("RIPEMD160WITHRSA", ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD160);
            AddAlgorithm("RIPEMD128WITHRSAENCRYPTION", ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD128);
            AddAlgorithm("RIPEMD128WITHRSA", ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD128);
            AddAlgorithm("RIPEMD256WITHRSAENCRYPTION", ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD256);
            AddAlgorithm("RIPEMD256WITHRSA", ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD256);

            AddAlgorithm("SHA1WITHDSA", IX9ObjectIdentifiers.IdDsaWithSha1);
            AddAlgorithm("SHA-1WITHDSA", IX9ObjectIdentifiers.IdDsaWithSha1);
            AddAlgorithm("DSAWITHSHA1", IX9ObjectIdentifiers.IdDsaWithSha1);
            AddAlgorithm("SHA224WITHDSA", INistObjectIdentifiers.DsaWithSha224);
            AddAlgorithm("SHA256WITHDSA", INistObjectIdentifiers.DsaWithSha256);
            AddAlgorithm("SHA384WITHDSA", INistObjectIdentifiers.DsaWithSha384);
            AddAlgorithm("SHA512WITHDSA", INistObjectIdentifiers.DsaWithSha512);

            AddAlgorithm("SHA3-224WITHDSA", INistObjectIdentifiers.IdDsaWithSha3_224);
            AddAlgorithm("SHA3-256WITHDSA", INistObjectIdentifiers.IdDsaWithSha3_256);
            AddAlgorithm("SHA3-384WITHDSA", INistObjectIdentifiers.IdDsaWithSha3_384);
            AddAlgorithm("SHA3-512WITHDSA", INistObjectIdentifiers.IdDsaWithSha3_512);

            AddAlgorithm("SHA1WITHECDSA", IX9ObjectIdentifiers.ECDsaWithSha1);
            AddAlgorithm("ECDSAWITHSHA1", IX9ObjectIdentifiers.ECDsaWithSha1);
            AddAlgorithm("SHA224WITHECDSA", IX9ObjectIdentifiers.ECDsaWithSha224);
            AddAlgorithm("SHA256WITHECDSA", IX9ObjectIdentifiers.ECDsaWithSha256);
            AddAlgorithm("SHA384WITHECDSA", IX9ObjectIdentifiers.ECDsaWithSha384);
            AddAlgorithm("SHA512WITHECDSA", IX9ObjectIdentifiers.ECDsaWithSha512);

            AddAlgorithm("SHA3-224WITHECDSA", INistObjectIdentifiers.IdEcdsaWithSha3_224);
            AddAlgorithm("SHA3-256WITHECDSA", INistObjectIdentifiers.IdEcdsaWithSha3_256);
            AddAlgorithm("SHA3-384WITHECDSA", INistObjectIdentifiers.IdEcdsaWithSha3_384);
            AddAlgorithm("SHA3-512WITHECDSA", INistObjectIdentifiers.IdEcdsaWithSha3_512);

            AddAlgorithm("SHA3-224WITHRSA", INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_224);
            AddAlgorithm("SHA3-256WITHRSA", INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_256);
            AddAlgorithm("SHA3-384WITHRSA", INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_384);
            AddAlgorithm("SHA3-512WITHRSA", INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_512);
            AddAlgorithm("SHA3-224WITHRSAENCRYPTION", INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_224);
            AddAlgorithm("SHA3-256WITHRSAENCRYPTION", INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_256);
            AddAlgorithm("SHA3-384WITHRSAENCRYPTION", INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_384);
            AddAlgorithm("SHA3-512WITHRSAENCRYPTION", INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_512);
            AddAlgorithm("GOST3411WITHGOST3410", ICryptoProObjectIdentifiers.GostR3411x94WithGostR3410x94);
            AddAlgorithm("GOST3411WITHGOST3410-94", ICryptoProObjectIdentifiers.GostR3411x94WithGostR3410x94);
            AddAlgorithm("GOST3411WITHECGOST3410", ICryptoProObjectIdentifiers.GostR3411x94WithGostR3410x2001);
            AddAlgorithm("GOST3411WITHECGOST3410-2001", ICryptoProObjectIdentifiers.GostR3411x94WithGostR3410x2001);
            AddAlgorithm("GOST3411WITHGOST3410-2001", ICryptoProObjectIdentifiers.GostR3411x94WithGostR3410x2001);
            AddAlgorithm("GOST3411WITHECGOST3410-2012-256", IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_256);
            AddAlgorithm("GOST3411WITHECGOST3410-2012-512", IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_512);
            AddAlgorithm("GOST3411WITHGOST3410-2012-256", IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_256);
            AddAlgorithm("GOST3411WITHGOST3410-2012-512", IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_512);
            AddAlgorithm("GOST3411-2012-256WITHECGOST3410-2012-256", IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_256);
            AddAlgorithm("GOST3411-2012-512WITHECGOST3410-2012-512", IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_512);
            AddAlgorithm("GOST3411-2012-256WITHGOST3410-2012-256", IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_256);
            AddAlgorithm("GOST3411-2012-512WITHGOST3410-2012-512", IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_512);

            // NOTE: Not in bc-java
            AddAlgorithm("GOST3411-2012-256WITHECGOST3410", IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_256);
            AddAlgorithm("GOST3411-2012-512WITHECGOST3410", IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_512);

            AddAlgorithm("SHA1WITHCVC-ECDSA", IEacObjectIdentifiers.id_TA_ECDSA_SHA_1);
            AddAlgorithm("SHA224WITHCVC-ECDSA", IEacObjectIdentifiers.id_TA_ECDSA_SHA_224);
            AddAlgorithm("SHA256WITHCVC-ECDSA", IEacObjectIdentifiers.id_TA_ECDSA_SHA_256);
            AddAlgorithm("SHA384WITHCVC-ECDSA", IEacObjectIdentifiers.id_TA_ECDSA_SHA_384);
            AddAlgorithm("SHA512WITHCVC-ECDSA", IEacObjectIdentifiers.id_TA_ECDSA_SHA_512);
            AddAlgorithm("SHA3-512WITHSPHINCS256", IBCObjectIdentifiers.sphincs256_with_SHA3_512);
            AddAlgorithm("SHA512WITHSPHINCS256", IBCObjectIdentifiers.sphincs256_with_SHA512);

            AddAlgorithm("SHA1WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_SHA1);
            AddAlgorithm("SHA224WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_SHA224);
            AddAlgorithm("SHA256WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_SHA256);
            AddAlgorithm("SHA384WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_SHA384);
            AddAlgorithm("SHA512WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_SHA512);
            AddAlgorithm("RIPEMD160WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_RIPEMD160);

            AddAlgorithm("SHA3-224WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_SHA3_224);
            AddAlgorithm("SHA3-256WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_SHA3_256);
            AddAlgorithm("SHA3-384WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_SHA3_384);
            AddAlgorithm("SHA3-512WITHPLAIN-ECDSA", IBsiObjectIdentifiers.ecdsa_plain_SHA3_512);

            // RFC 8692
            AddAlgorithm("SHAKE128WITHRSAPSS", IX509ObjectIdentifiers.id_RSASSA_PSS_SHAKE128);
            AddAlgorithm("SHAKE256WITHRSAPSS", IX509ObjectIdentifiers.id_RSASSA_PSS_SHAKE256);
            AddAlgorithm("SHAKE128WITHRSASSA-PSS", IX509ObjectIdentifiers.id_RSASSA_PSS_SHAKE128);
            AddAlgorithm("SHAKE256WITHRSASSA-PSS", IX509ObjectIdentifiers.id_RSASSA_PSS_SHAKE256);
            AddAlgorithm("SHAKE128WITHECDSA", IX509ObjectIdentifiers.id_ecdsa_with_shake128);
            AddAlgorithm("SHAKE256WITHECDSA", IX509ObjectIdentifiers.id_ecdsa_with_shake256);

            //AddAlgorithm("RIPEMD160WITHSM2", GMObjectIdentifiers.sm2sign_with_rmd160);
            //AddAlgorithm("SHA1WITHSM2", GMObjectIdentifiers.sm2sign_with_sha1);
            //AddAlgorithm("SHA224WITHSM2", GMObjectIdentifiers.sm2sign_with_sha224);
            AddAlgorithm("SHA256WITHSM2", IGMObjectIdentifiers.sm2sign_with_sha256);
            //AddAlgorithm("SHA384WITHSM2", GMObjectIdentifiers.sm2sign_with_sha384);
            //AddAlgorithm("SHA512WITHSM2", GMObjectIdentifiers.sm2sign_with_sha512);
            AddAlgorithm("SM3WITHSM2", IGMObjectIdentifiers.sm2sign_with_sm3);

            AddAlgorithm("SHA256WITHXMSS", IBCObjectIdentifiers.xmss_SHA256ph);
            AddAlgorithm("SHA512WITHXMSS", IBCObjectIdentifiers.xmss_SHA512ph);
            AddAlgorithm("SHAKE128WITHXMSS", IBCObjectIdentifiers.xmss_SHAKE128ph);
            AddAlgorithm("SHAKE256WITHXMSS", IBCObjectIdentifiers.xmss_SHAKE256ph);

            AddAlgorithm("SHA256WITHXMSSMT", IBCObjectIdentifiers.xmss_mt_SHA256ph);
            AddAlgorithm("SHA512WITHXMSSMT", IBCObjectIdentifiers.xmss_mt_SHA512ph);
            AddAlgorithm("SHAKE128WITHXMSSMT", IBCObjectIdentifiers.xmss_mt_SHAKE128ph);
            AddAlgorithm("SHAKE256WITHXMSSMT", IBCObjectIdentifiers.xmss_mt_SHAKE256ph);

            AddAlgorithm("SHA256WITHXMSS-SHA256", IBCObjectIdentifiers.xmss_SHA256ph);
            AddAlgorithm("SHA512WITHXMSS-SHA512", IBCObjectIdentifiers.xmss_SHA512ph);
            AddAlgorithm("SHAKE128WITHXMSS-SHAKE128", IBCObjectIdentifiers.xmss_SHAKE128ph);
            AddAlgorithm("SHAKE256WITHXMSS-SHAKE256", IBCObjectIdentifiers.xmss_SHAKE256ph);

            AddAlgorithm("SHA256WITHXMSSMT-SHA256", IBCObjectIdentifiers.xmss_mt_SHA256ph);
            AddAlgorithm("SHA512WITHXMSSMT-SHA512", IBCObjectIdentifiers.xmss_mt_SHA512ph);
            AddAlgorithm("SHAKE128WITHXMSSMT-SHAKE128", IBCObjectIdentifiers.xmss_mt_SHAKE128ph);
            AddAlgorithm("SHAKE256WITHXMSSMT-SHAKE256", IBCObjectIdentifiers.xmss_mt_SHAKE256ph);

            AddAlgorithm("LMS", IPkcsObjectIdentifiers.IdAlgHssLmsHashsig);

            AddAlgorithm("XMSS", IIanaObjectIdentifiers.id_alg_xmss_hashsig);   // RFC 9802
            AddAlgorithm("XMSS-SHA256", IBCObjectIdentifiers.xmss_SHA256);
            AddAlgorithm("XMSS-SHA512", IBCObjectIdentifiers.xmss_SHA512);
            AddAlgorithm("XMSS-SHAKE128", IBCObjectIdentifiers.xmss_SHAKE128);
            AddAlgorithm("XMSS-SHAKE256", IBCObjectIdentifiers.xmss_SHAKE256);

            AddAlgorithm("XMSSMT", IIanaObjectIdentifiers.id_alg_xmssmt_hashsig);   // RFC 9802
            AddAlgorithm("XMSSMT-SHA256", IBCObjectIdentifiers.xmss_mt_SHA256);
            AddAlgorithm("XMSSMT-SHA512", IBCObjectIdentifiers.xmss_mt_SHA512);
            AddAlgorithm("XMSSMT-SHAKE128", IBCObjectIdentifiers.xmss_mt_SHAKE128);
            AddAlgorithm("XMSSMT-SHAKE256", IBCObjectIdentifiers.xmss_mt_SHAKE256);

            AddAlgorithm("SPHINCS+", IBCObjectIdentifiers.sphincsPlus);
            AddAlgorithm("SPHINCSPLUS", IBCObjectIdentifiers.sphincsPlus);

            AddAlgorithm("DILITHIUM2", IBCObjectIdentifiers.dilithium2);
            AddAlgorithm("DILITHIUM3", IBCObjectIdentifiers.dilithium3);
            AddAlgorithm("DILITHIUM5", IBCObjectIdentifiers.dilithium5);
            AddAlgorithm("DILITHIUM2-AES", IBCObjectIdentifiers.dilithium2_aes);
            AddAlgorithm("DILITHIUM3-AES", IBCObjectIdentifiers.dilithium3_aes);
            AddAlgorithm("DILITHIUM5-AES", IBCObjectIdentifiers.dilithium5_aes);

            AddAlgorithm("FALCON-512", IBCObjectIdentifiers.falcon_512);
            AddAlgorithm("FALCON-1024", IBCObjectIdentifiers.falcon_1024);

            AddAlgorithm("PICNIC", IBCObjectIdentifiers.picnic_signature);
            AddAlgorithm("SHA512WITHPICNIC", IBCObjectIdentifiers.picnic_with_sha512);
            AddAlgorithm("SHA3-512WITHPICNIC", IBCObjectIdentifiers.picnic_with_sha3_512);
            AddAlgorithm("SHAKE256WITHPICNIC", IBCObjectIdentifiers.picnic_with_shake256);

            //
            // According to RFC 3279, the ASN.1 encoding SHALL (id-dsa-with-sha1) or MUST (ecdsa-with-SHA*) omit the parameters field.
            // The parameters field SHALL be NULL for RSA based signature algorithms.
            //

            NoParams.Add(IX9ObjectIdentifiers.IdDsaWithSha1);
            NoParams.Add(INistObjectIdentifiers.DsaWithSha224);
            NoParams.Add(INistObjectIdentifiers.DsaWithSha256);
            NoParams.Add(INistObjectIdentifiers.DsaWithSha384);
            NoParams.Add(INistObjectIdentifiers.DsaWithSha512);

            NoParams.Add(INistObjectIdentifiers.IdDsaWithSha3_224);
            NoParams.Add(INistObjectIdentifiers.IdDsaWithSha3_256);
            NoParams.Add(INistObjectIdentifiers.IdDsaWithSha3_384);
            NoParams.Add(INistObjectIdentifiers.IdDsaWithSha3_512);

            NoParams.Add(IX9ObjectIdentifiers.ECDsaWithSha1);
            NoParams.Add(IOiwObjectIdentifiers.DsaWithSha1);
            NoParams.Add(IX9ObjectIdentifiers.ECDsaWithSha224);
            NoParams.Add(IX9ObjectIdentifiers.ECDsaWithSha256);
            NoParams.Add(IX9ObjectIdentifiers.ECDsaWithSha384);
            NoParams.Add(IX9ObjectIdentifiers.ECDsaWithSha512);

            NoParams.Add(INistObjectIdentifiers.IdEcdsaWithSha3_224);
            NoParams.Add(INistObjectIdentifiers.IdEcdsaWithSha3_256);
            NoParams.Add(INistObjectIdentifiers.IdEcdsaWithSha3_384);
            NoParams.Add(INistObjectIdentifiers.IdEcdsaWithSha3_512);

            NoParams.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA1);
            NoParams.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA224);
            NoParams.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA256);
            NoParams.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA384);
            NoParams.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA512);

            NoParams.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA3_224);
            NoParams.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA3_256);
            NoParams.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA3_384);
            NoParams.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA3_512);

            //
            // RFC 4491
            //
            NoParams.Add(ICryptoProObjectIdentifiers.GostR3411x94WithGostR3410x94);
            NoParams.Add(ICryptoProObjectIdentifiers.GostR3411x94WithGostR3410x2001);
            NoParams.Add(IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_256);
            NoParams.Add(IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_512);

            //
            // SPHINCS-256
            //
            NoParams.Add(IBCObjectIdentifiers.sphincs256_with_SHA512);
            NoParams.Add(IBCObjectIdentifiers.sphincs256_with_SHA3_512);

            //
            // SPHINCS-PLUS
            //
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus);
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus_sha2_128s_r3);
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus_sha2_128f_r3);
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus_shake_128s_r3);
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus_shake_128f_r3);
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus_haraka_128s_r3);
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus_haraka_128f_r3);
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus_sha2_192s_r3);
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus_sha2_192f_r3);
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus_shake_192s_r3);
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus_shake_192f_r3);
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus_haraka_192s_r3);
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus_haraka_192f_r3);
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus_sha2_256s_r3);
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus_sha2_256f_r3);
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus_shake_256s_r3);
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus_shake_256f_r3);
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus_haraka_256s_r3);
            NoParams.Add(IBCObjectIdentifiers.sphincsPlus_haraka_256f_r3);

            //
            // Dilithium
            //
            NoParams.Add(IBCObjectIdentifiers.dilithium);
            NoParams.Add(IBCObjectIdentifiers.dilithium2);
            NoParams.Add(IBCObjectIdentifiers.dilithium3);
            NoParams.Add(IBCObjectIdentifiers.dilithium5);
            NoParams.Add(IBCObjectIdentifiers.dilithium2_aes);
            NoParams.Add(IBCObjectIdentifiers.dilithium3_aes);
            NoParams.Add(IBCObjectIdentifiers.dilithium5_aes);

            //
            // Falcon
            //
            NoParams.Add(IBCObjectIdentifiers.falcon);
            NoParams.Add(IBCObjectIdentifiers.falcon_512);
            NoParams.Add(IBCObjectIdentifiers.falcon_1024);

            //
            // Picnic
            //
            NoParams.Add(IBCObjectIdentifiers.picnic_signature);
            NoParams.Add(IBCObjectIdentifiers.picnic_with_sha512);
            NoParams.Add(IBCObjectIdentifiers.picnic_with_sha3_512);
            NoParams.Add(IBCObjectIdentifiers.picnic_with_shake256);

            //
            // XMSS
            //
            NoParams.Add(IBCObjectIdentifiers.xmss_SHA256ph);
            NoParams.Add(IBCObjectIdentifiers.xmss_SHA512ph);
            NoParams.Add(IBCObjectIdentifiers.xmss_SHAKE128ph);
            NoParams.Add(IBCObjectIdentifiers.xmss_SHAKE256ph);
            NoParams.Add(IBCObjectIdentifiers.xmss_mt_SHA256ph);
            NoParams.Add(IBCObjectIdentifiers.xmss_mt_SHA512ph);
            NoParams.Add(IBCObjectIdentifiers.xmss_mt_SHAKE128ph);
            NoParams.Add(IBCObjectIdentifiers.xmss_mt_SHAKE256ph);

            NoParams.Add(IBCObjectIdentifiers.xmss_SHA256);
            NoParams.Add(IBCObjectIdentifiers.xmss_SHA512);
            NoParams.Add(IBCObjectIdentifiers.xmss_SHAKE128);
            NoParams.Add(IBCObjectIdentifiers.xmss_SHAKE256);
            NoParams.Add(IBCObjectIdentifiers.xmss_mt_SHA256);
            NoParams.Add(IBCObjectIdentifiers.xmss_mt_SHA512);
            NoParams.Add(IBCObjectIdentifiers.xmss_mt_SHAKE128);
            NoParams.Add(IBCObjectIdentifiers.xmss_mt_SHAKE256);

            NoParams.Add(IIsaraObjectIdentifiers.id_alg_xmss);
            NoParams.Add(IIsaraObjectIdentifiers.id_alg_xmssmt);
            NoParams.Add(IIanaObjectIdentifiers.id_alg_xmss_hashsig);
            NoParams.Add(IIanaObjectIdentifiers.id_alg_xmssmt_hashsig);

            //
            // qTESLA
            //
            NoParams.Add(IBCObjectIdentifiers.qTESLA_p_I);
            NoParams.Add(IBCObjectIdentifiers.qTESLA_p_III);

            //
            // SM2
            //
            //NoParams.Add(GMObjectIdentifiers.sm2sign_with_rmd160);
            //NoParams.Add(GMObjectIdentifiers.sm2sign_with_sha1);
            //NoParams.Add(GMObjectIdentifiers.sm2sign_with_sha224);
            NoParams.Add(IGMObjectIdentifiers.sm2sign_with_sha256);
            //NoParams.Add(GMObjectIdentifiers.sm2sign_with_sha384);
            //NoParams.Add(GMObjectIdentifiers.sm2sign_with_sha512);
            NoParams.Add(IGMObjectIdentifiers.sm2sign_with_sm3);

            // RFC 8692
            NoParams.Add(IX509ObjectIdentifiers.id_RSASSA_PSS_SHAKE128);
            NoParams.Add(IX509ObjectIdentifiers.id_RSASSA_PSS_SHAKE256);
            NoParams.Add(IX509ObjectIdentifiers.id_ecdsa_with_shake128);
            NoParams.Add(IX509ObjectIdentifiers.id_ecdsa_with_shake256);

            //
            // PKCS 1.5 encrypted  algorithms
            //
            Pkcs15RsaEncryption.Add(IPkcsObjectIdentifiers.Sha1WithRsaEncryption);
            Pkcs15RsaEncryption.Add(IPkcsObjectIdentifiers.Sha224WithRsaEncryption);
            Pkcs15RsaEncryption.Add(IPkcsObjectIdentifiers.Sha256WithRsaEncryption);
            Pkcs15RsaEncryption.Add(IPkcsObjectIdentifiers.Sha384WithRsaEncryption);
            Pkcs15RsaEncryption.Add(IPkcsObjectIdentifiers.Sha512WithRsaEncryption);
            Pkcs15RsaEncryption.Add(IPkcsObjectIdentifiers.Sha512_224WithRSAEncryption);
            Pkcs15RsaEncryption.Add(IPkcsObjectIdentifiers.Sha512_256WithRSAEncryption);
            Pkcs15RsaEncryption.Add(ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD128);
            Pkcs15RsaEncryption.Add(ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD160);
            Pkcs15RsaEncryption.Add(ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD256);
            Pkcs15RsaEncryption.Add(INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_224);
            Pkcs15RsaEncryption.Add(INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_256);
            Pkcs15RsaEncryption.Add(INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_384);
            Pkcs15RsaEncryption.Add(INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_512);

            //
            // explicit params
            //
            var ripeMD128AlgID = new AlgorithmIdentifier(ITeleTrusTObjectIdentifiers.RipeMD128, DerNull.Instance);
            AddParameters("RIPEMD128WITHRSAANDMGF1", CreatePssParams(ripeMD128AlgID, 16));

            var ripeMD160AlgID = new AlgorithmIdentifier(ITeleTrusTObjectIdentifiers.RipeMD160, DerNull.Instance);
            AddParameters("RIPEMD160WITHRSAANDMGF1", CreatePssParams(ripeMD160AlgID, 20));

            var ripeMD256AlgID = new AlgorithmIdentifier(ITeleTrusTObjectIdentifiers.RipeMD256, DerNull.Instance);
            AddParameters("RIPEMD256WITHRSAANDMGF1", CreatePssParams(ripeMD256AlgID, 32));

            var sha1AlgID = new AlgorithmIdentifier(IOiwObjectIdentifiers.IdSha1, DerNull.Instance);
            AddParameters("SHA1WITHRSAANDMGF1", CreatePssParams(sha1AlgID, 20));

            var sha224AlgID = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha224, DerNull.Instance);
            AddParameters("SHA224WITHRSAANDMGF1", CreatePssParams(sha224AlgID, 28));

            var sha256AlgID = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha256, DerNull.Instance);
            AddParameters("SHA256WITHRSAANDMGF1", CreatePssParams(sha256AlgID, 32));

            var sha384AlgID = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha384, DerNull.Instance);
            AddParameters("SHA384WITHRSAANDMGF1", CreatePssParams(sha384AlgID, 48));

            var sha512AlgID = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha512, DerNull.Instance);
            AddParameters("SHA512WITHRSAANDMGF1", CreatePssParams(sha512AlgID, 64));

            var sha3_224AlgID = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha3_224, DerNull.Instance);
            AddParameters("SHA3-224WITHRSAANDMGF1", CreatePssParams(sha3_224AlgID, 28));

            var sha3_256AlgID = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha3_256, DerNull.Instance);
            AddParameters("SHA3-256WITHRSAANDMGF1", CreatePssParams(sha3_256AlgID, 32));

            var sha3_384AlgID = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha3_384, DerNull.Instance);
            AddParameters("SHA3-384WITHRSAANDMGF1", CreatePssParams(sha3_384AlgID, 48));

            var sha3_512AlgID = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha3_512, DerNull.Instance);
            AddParameters("SHA3-512WITHRSAANDMGF1", CreatePssParams(sha3_512AlgID, 64));

            //
            // digests
            //
            AddDigestOid(IPkcsObjectIdentifiers.Sha224WithRsaEncryption, INistObjectIdentifiers.IdSha224);
            AddDigestOid(IPkcsObjectIdentifiers.Sha256WithRsaEncryption, INistObjectIdentifiers.IdSha256);
            AddDigestOid(IPkcsObjectIdentifiers.Sha384WithRsaEncryption, INistObjectIdentifiers.IdSha384);
            AddDigestOid(IPkcsObjectIdentifiers.Sha512WithRsaEncryption, INistObjectIdentifiers.IdSha512);
            AddDigestOid(IPkcsObjectIdentifiers.Sha512_224WithRSAEncryption, INistObjectIdentifiers.IdSha512_224);
            AddDigestOid(IPkcsObjectIdentifiers.Sha512_256WithRSAEncryption, INistObjectIdentifiers.IdSha512_256);
            AddDigestOid(INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_224, INistObjectIdentifiers.IdSha3_224);
            AddDigestOid(INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_256, INistObjectIdentifiers.IdSha3_256);
            AddDigestOid(INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_384, INistObjectIdentifiers.IdSha3_384);
            AddDigestOid(INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_512, INistObjectIdentifiers.IdSha3_512);

            AddDigestOid(IPkcsObjectIdentifiers.MD2WithRsaEncryption, IPkcsObjectIdentifiers.Md2);
            AddDigestOid(IPkcsObjectIdentifiers.MD4WithRsaEncryption, IPkcsObjectIdentifiers.Md4);
            AddDigestOid(IPkcsObjectIdentifiers.MD5WithRsaEncryption, IPkcsObjectIdentifiers.Md5);
            AddDigestOid(IPkcsObjectIdentifiers.Sha1WithRsaEncryption, IOiwObjectIdentifiers.IdSha1);
            AddDigestOid(ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD128, ITeleTrusTObjectIdentifiers.RipeMD128);
            AddDigestOid(ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD160, ITeleTrusTObjectIdentifiers.RipeMD160);
            AddDigestOid(ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD256, ITeleTrusTObjectIdentifiers.RipeMD256);
            AddDigestOid(ICryptoProObjectIdentifiers.GostR3411x94WithGostR3410x94, ICryptoProObjectIdentifiers.GostR3411);
            AddDigestOid(ICryptoProObjectIdentifiers.GostR3411x94WithGostR3410x2001, ICryptoProObjectIdentifiers.GostR3411);
            AddDigestOid(IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_256, IRosstandartObjectIdentifiers.id_tc26_gost_3411_12_256);
            AddDigestOid(IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_512, IRosstandartObjectIdentifiers.id_tc26_gost_3411_12_512);

            AddDigestOid(IX9ObjectIdentifiers.IdDsaWithSha1, IOiwObjectIdentifiers.IdSha1);
            AddDigestOid(IOiwObjectIdentifiers.DsaWithSha1, IOiwObjectIdentifiers.IdSha1);
            AddDigestOid(INistObjectIdentifiers.DsaWithSha224, INistObjectIdentifiers.IdSha224);
            AddDigestOid(INistObjectIdentifiers.DsaWithSha256, INistObjectIdentifiers.IdSha256);
            AddDigestOid(INistObjectIdentifiers.DsaWithSha384, INistObjectIdentifiers.IdSha384);
            AddDigestOid(INistObjectIdentifiers.DsaWithSha512, INistObjectIdentifiers.IdSha512);

            AddDigestOid(INistObjectIdentifiers.IdDsaWithSha3_224, INistObjectIdentifiers.IdSha3_224);
            AddDigestOid(INistObjectIdentifiers.IdDsaWithSha3_256, INistObjectIdentifiers.IdSha3_256);
            AddDigestOid(INistObjectIdentifiers.IdDsaWithSha3_384, INistObjectIdentifiers.IdSha3_384);
            AddDigestOid(INistObjectIdentifiers.IdDsaWithSha3_512, INistObjectIdentifiers.IdSha3_512);

            AddDigestOid(IX9ObjectIdentifiers.ECDsaWithSha1, IOiwObjectIdentifiers.IdSha1);
            AddDigestOid(IX9ObjectIdentifiers.ECDsaWithSha224, INistObjectIdentifiers.IdSha224);
            AddDigestOid(IX9ObjectIdentifiers.ECDsaWithSha256, INistObjectIdentifiers.IdSha256);
            AddDigestOid(IX9ObjectIdentifiers.ECDsaWithSha384, INistObjectIdentifiers.IdSha384);
            AddDigestOid(IX9ObjectIdentifiers.ECDsaWithSha512, INistObjectIdentifiers.IdSha512);

            AddDigestOid(INistObjectIdentifiers.IdEcdsaWithSha3_224, INistObjectIdentifiers.IdSha3_224);
            AddDigestOid(INistObjectIdentifiers.IdEcdsaWithSha3_256, INistObjectIdentifiers.IdSha3_256);
            AddDigestOid(INistObjectIdentifiers.IdEcdsaWithSha3_384, INistObjectIdentifiers.IdSha3_384);
            AddDigestOid(INistObjectIdentifiers.IdEcdsaWithSha3_512, INistObjectIdentifiers.IdSha3_512);

            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_sha2_128s_r3, INistObjectIdentifiers.IdSha256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_sha2_128f_r3, INistObjectIdentifiers.IdSha256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_shake_128s_r3, INistObjectIdentifiers.IdShake256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_shake_128f_r3, INistObjectIdentifiers.IdShake256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_sha2_192s_r3, INistObjectIdentifiers.IdSha256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_sha2_192f_r3, INistObjectIdentifiers.IdSha256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_shake_192s_r3, INistObjectIdentifiers.IdShake256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_shake_192f_r3, INistObjectIdentifiers.IdShake256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_sha2_256s_r3, INistObjectIdentifiers.IdSha256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_sha2_256f_r3, INistObjectIdentifiers.IdSha256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_shake_256s_r3, INistObjectIdentifiers.IdShake256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_shake_256f_r3, INistObjectIdentifiers.IdShake256);

            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_sha2_128s_r3_simple, INistObjectIdentifiers.IdSha256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_sha2_128f_r3_simple, INistObjectIdentifiers.IdSha256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_shake_128s_r3_simple, INistObjectIdentifiers.IdShake256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_shake_128f_r3_simple, INistObjectIdentifiers.IdShake256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_sha2_192s_r3_simple, INistObjectIdentifiers.IdSha256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_sha2_192f_r3_simple, INistObjectIdentifiers.IdSha256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_shake_192s_r3_simple, INistObjectIdentifiers.IdShake256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_shake_192f_r3_simple, INistObjectIdentifiers.IdShake256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_sha2_256s_r3_simple, INistObjectIdentifiers.IdSha256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_sha2_256f_r3_simple, INistObjectIdentifiers.IdSha256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_shake_256s_r3_simple, INistObjectIdentifiers.IdShake256);
            AddDigestOid(IBCObjectIdentifiers.sphincsPlus_shake_256f_r3_simple, INistObjectIdentifiers.IdShake256);

            //AddDigestOid(GMObjectIdentifiers.sm2sign_with_rmd160, TeleTrusTObjectIdentifiers.RipeMD160);
            //AddDigestOid(GMObjectIdentifiers.sm2sign_with_sha1, OiwObjectIdentifiers.IdSha1);
            //AddDigestOid(GMObjectIdentifiers.sm2sign_with_sha224, NistObjectIdentifiers.IdSha224);
            AddDigestOid(IGMObjectIdentifiers.sm2sign_with_sha256, INistObjectIdentifiers.IdSha256);
            //AddDigestOid(GMObjectIdentifiers.sm2sign_with_sha384, NistObjectIdentifiers.IdSha384);
            //AddDigestOid(GMObjectIdentifiers.sm2sign_with_sha512, NistObjectIdentifiers.IdSha512);
            AddDigestOid(IGMObjectIdentifiers.sm2sign_with_sm3, IGMObjectIdentifiers.sm3);

            AddDigestOid(IX509ObjectIdentifiers.id_RSASSA_PSS_SHAKE128, INistObjectIdentifiers.IdShake128);
            AddDigestOid(IX509ObjectIdentifiers.id_RSASSA_PSS_SHAKE256, INistObjectIdentifiers.IdShake256);
            AddDigestOid(IX509ObjectIdentifiers.id_ecdsa_with_shake128, INistObjectIdentifiers.IdShake128);
            AddDigestOid(IX509ObjectIdentifiers.id_ecdsa_with_shake256, INistObjectIdentifiers.IdShake256);

            /*
             * EdDSA
             */
            AddAlgorithm("Ed25519", IEdECObjectIdentifiers.id_Ed25519, digestOid: null, isNoParams: true);
            AddAlgorithm("Ed448", IEdECObjectIdentifiers.id_Ed448, digestOid: null, isNoParams: true);

            /*
             * ML-DSA
             */
            foreach (MLDsaParameters mlDsa in MLDsaParameters.ByName.Values)
            {
                AddAlgorithm(mlDsa.Name, mlDsa.Oid, mlDsa.PreHashOid, isNoParams: true);
            }

            /*
             * SLH-DSA
             */
            foreach (SlhDsaParameters slhDsa in SlhDsaParameters.ByName.Values)
            {
                AddAlgorithm(slhDsa.Name, slhDsa.Oid, slhDsa.PreHashOid, isNoParams: true);
            }

            /*
             * Composite ML-DSA
             */
            foreach (CompositeMLDsaParameters compositeMLDsa in CompositeMLDsaParameters.ByName.Values)
            {
                AddAlgorithm(compositeMLDsa.Name, compositeMLDsa.Oid, digestOid: null, isNoParams: true);
            }
        }

        protected DefaultSignatureAlgorithmFinder()
        {
        }

        public virtual AlgorithmIdentifier Find(string signatureName)
        {
            if (!Algorithms.TryGetValue(signatureName, out var sigAlgOid))
                throw new ArgumentException($"Unknown signature name: {signatureName}", nameof(signatureName));

            if (NoParams.Contains(sigAlgOid))
                return new AlgorithmIdentifier(sigAlgOid);

            if (!Parameters.TryGetValue(signatureName, out var sigAlgParams))
            {
                sigAlgParams = DerNull.Instance;
            }

            return new AlgorithmIdentifier(sigAlgOid, sigAlgParams);
        }
    }
}
