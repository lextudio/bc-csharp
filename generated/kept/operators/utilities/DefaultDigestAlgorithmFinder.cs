using System;
using System.Collections.Generic;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.BC;
using Org.BouncyCastle.Asn1.Bsi;
using Org.BouncyCastle.Asn1.CryptoPro;
using Org.BouncyCastle.Asn1.Eac;
using Org.BouncyCastle.Asn1.EdEC;
using Org.BouncyCastle.Asn1.GM;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Rosstandart;
using Org.BouncyCastle.Asn1.TeleTrust;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Operators.Utilities
{
    /// <summary>The default finder of digest algorithm identifiers.</summary>
    public class DefaultDigestAlgorithmFinder
        : IDigestAlgorithmFinder
    {
        public static readonly DefaultDigestAlgorithmFinder Instance = new DefaultDigestAlgorithmFinder();

        private static readonly Dictionary<DerObjectIdentifier, DerObjectIdentifier> DigestOids =
            new Dictionary<DerObjectIdentifier, DerObjectIdentifier>();
        private static readonly Dictionary<string, DerObjectIdentifier> DigestNameToOids =
            new Dictionary<string, DerObjectIdentifier>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<DerObjectIdentifier, AlgorithmIdentifier> DigestOidToAlgIDs =
            new Dictionary<DerObjectIdentifier, AlgorithmIdentifier>();

        static DefaultDigestAlgorithmFinder()
        {
            //
            // digests
            //
            DigestOids.Add(IOiwObjectIdentifiers.MD4WithRsaEncryption, IPkcsObjectIdentifiers.Md4);
            DigestOids.Add(IOiwObjectIdentifiers.MD4WithRsa, IPkcsObjectIdentifiers.Md4);
            DigestOids.Add(IOiwObjectIdentifiers.MD5WithRsa, IPkcsObjectIdentifiers.Md5);
            DigestOids.Add(IOiwObjectIdentifiers.Sha1WithRsa, IOiwObjectIdentifiers.IdSha1);

            DigestOids.Add(IPkcsObjectIdentifiers.Sha224WithRsaEncryption, INistObjectIdentifiers.IdSha224);
            DigestOids.Add(IPkcsObjectIdentifiers.Sha256WithRsaEncryption, INistObjectIdentifiers.IdSha256);
            DigestOids.Add(IPkcsObjectIdentifiers.Sha384WithRsaEncryption, INistObjectIdentifiers.IdSha384);
            DigestOids.Add(IPkcsObjectIdentifiers.Sha512WithRsaEncryption, INistObjectIdentifiers.IdSha512);
            DigestOids.Add(IPkcsObjectIdentifiers.Sha512_224WithRSAEncryption, INistObjectIdentifiers.IdSha512_224);
            DigestOids.Add(IPkcsObjectIdentifiers.Sha512_256WithRSAEncryption, INistObjectIdentifiers.IdSha512_256);
            DigestOids.Add(IPkcsObjectIdentifiers.MD2WithRsaEncryption, IPkcsObjectIdentifiers.Md2);
            DigestOids.Add(IPkcsObjectIdentifiers.MD4WithRsaEncryption, IPkcsObjectIdentifiers.Md4);
            DigestOids.Add(IPkcsObjectIdentifiers.MD5WithRsaEncryption, IPkcsObjectIdentifiers.Md5);
            DigestOids.Add(IPkcsObjectIdentifiers.Sha1WithRsaEncryption, IOiwObjectIdentifiers.IdSha1);

            DigestOids.Add(IX9ObjectIdentifiers.IdDsaWithSha1, IOiwObjectIdentifiers.IdSha1);
            DigestOids.Add(IOiwObjectIdentifiers.DsaWithSha1, IOiwObjectIdentifiers.IdSha1);
            DigestOids.Add(INistObjectIdentifiers.DsaWithSha224, INistObjectIdentifiers.IdSha224);
            DigestOids.Add(INistObjectIdentifiers.DsaWithSha256, INistObjectIdentifiers.IdSha256);
            DigestOids.Add(INistObjectIdentifiers.DsaWithSha384, INistObjectIdentifiers.IdSha384);
            DigestOids.Add(INistObjectIdentifiers.DsaWithSha512, INistObjectIdentifiers.IdSha512);

            DigestOids.Add(INistObjectIdentifiers.IdDsaWithSha3_224, INistObjectIdentifiers.IdSha3_224);
            DigestOids.Add(INistObjectIdentifiers.IdDsaWithSha3_256, INistObjectIdentifiers.IdSha3_256);
            DigestOids.Add(INistObjectIdentifiers.IdDsaWithSha3_384, INistObjectIdentifiers.IdSha3_384);
            DigestOids.Add(INistObjectIdentifiers.IdDsaWithSha3_512, INistObjectIdentifiers.IdSha3_512);

            DigestOids.Add(IX9ObjectIdentifiers.ECDsaWithSha1, IOiwObjectIdentifiers.IdSha1);
            DigestOids.Add(IX9ObjectIdentifiers.ECDsaWithSha224, INistObjectIdentifiers.IdSha224);
            DigestOids.Add(IX9ObjectIdentifiers.ECDsaWithSha256, INistObjectIdentifiers.IdSha256);
            DigestOids.Add(IX9ObjectIdentifiers.ECDsaWithSha384, INistObjectIdentifiers.IdSha384);
            DigestOids.Add(IX9ObjectIdentifiers.ECDsaWithSha512, INistObjectIdentifiers.IdSha512);

            DigestOids.Add(INistObjectIdentifiers.IdEcdsaWithSha3_224, INistObjectIdentifiers.IdSha3_224);
            DigestOids.Add(INistObjectIdentifiers.IdEcdsaWithSha3_256, INistObjectIdentifiers.IdSha3_256);
            DigestOids.Add(INistObjectIdentifiers.IdEcdsaWithSha3_384, INistObjectIdentifiers.IdSha3_384);
            DigestOids.Add(INistObjectIdentifiers.IdEcdsaWithSha3_512, INistObjectIdentifiers.IdSha3_512);

            DigestOids.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA1, IOiwObjectIdentifiers.IdSha1);
            DigestOids.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA224, INistObjectIdentifiers.IdSha224);
            DigestOids.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA256, INistObjectIdentifiers.IdSha256);
            DigestOids.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA384, INistObjectIdentifiers.IdSha384);
            DigestOids.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA512, INistObjectIdentifiers.IdSha512);
            DigestOids.Add(IBsiObjectIdentifiers.ecdsa_plain_RIPEMD160, ITeleTrusTObjectIdentifiers.RipeMD160);

            DigestOids.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA3_224, INistObjectIdentifiers.IdSha3_224);
            DigestOids.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA3_256, INistObjectIdentifiers.IdSha3_256);
            DigestOids.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA3_384, INistObjectIdentifiers.IdSha3_384);
            DigestOids.Add(IBsiObjectIdentifiers.ecdsa_plain_SHA3_512, INistObjectIdentifiers.IdSha3_512);

            DigestOids.Add(IEacObjectIdentifiers.id_TA_ECDSA_SHA_1, IOiwObjectIdentifiers.IdSha1);
            DigestOids.Add(IEacObjectIdentifiers.id_TA_ECDSA_SHA_224, INistObjectIdentifiers.IdSha224);
            DigestOids.Add(IEacObjectIdentifiers.id_TA_ECDSA_SHA_256, INistObjectIdentifiers.IdSha256);
            DigestOids.Add(IEacObjectIdentifiers.id_TA_ECDSA_SHA_384, INistObjectIdentifiers.IdSha384);
            DigestOids.Add(IEacObjectIdentifiers.id_TA_ECDSA_SHA_512, INistObjectIdentifiers.IdSha512);

            DigestOids.Add(INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_224, INistObjectIdentifiers.IdSha3_224);
            DigestOids.Add(INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_256, INistObjectIdentifiers.IdSha3_256);
            DigestOids.Add(INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_384, INistObjectIdentifiers.IdSha3_384);
            DigestOids.Add(INistObjectIdentifiers.IdRsassaPkcs1V15WithSha3_512, INistObjectIdentifiers.IdSha3_512);

            DigestOids.Add(ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD128, ITeleTrusTObjectIdentifiers.RipeMD128);
            DigestOids.Add(ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD160, ITeleTrusTObjectIdentifiers.RipeMD160);
            DigestOids.Add(ITeleTrusTObjectIdentifiers.RsaSignatureWithRipeMD256, ITeleTrusTObjectIdentifiers.RipeMD256);

            DigestOids.Add(ICryptoProObjectIdentifiers.GostR3411x94WithGostR3410x94, ICryptoProObjectIdentifiers.GostR3411);
            DigestOids.Add(ICryptoProObjectIdentifiers.GostR3411x94WithGostR3410x2001, ICryptoProObjectIdentifiers.GostR3411);
            DigestOids.Add(IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_256, IRosstandartObjectIdentifiers.id_tc26_gost_3411_12_256);
            DigestOids.Add(IRosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_512, IRosstandartObjectIdentifiers.id_tc26_gost_3411_12_512);

            DigestOids.Add(IBCObjectIdentifiers.sphincs256_with_SHA3_512, INistObjectIdentifiers.IdSha3_512);
            DigestOids.Add(IBCObjectIdentifiers.sphincs256_with_SHA512, INistObjectIdentifiers.IdSha512);

            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_sha2_128s_r3, INistObjectIdentifiers.IdSha256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_sha2_128f_r3, INistObjectIdentifiers.IdSha256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_shake_128s_r3, INistObjectIdentifiers.IdShake256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_shake_128f_r3, INistObjectIdentifiers.IdShake256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_sha2_192s_r3, INistObjectIdentifiers.IdSha256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_sha2_192f_r3, INistObjectIdentifiers.IdSha256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_shake_192s_r3, INistObjectIdentifiers.IdShake256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_shake_192f_r3, INistObjectIdentifiers.IdShake256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_sha2_256s_r3, INistObjectIdentifiers.IdSha256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_sha2_256f_r3, INistObjectIdentifiers.IdSha256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_shake_256s_r3, INistObjectIdentifiers.IdShake256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_shake_256f_r3, INistObjectIdentifiers.IdShake256);

            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_sha2_128s_r3_simple, INistObjectIdentifiers.IdSha256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_sha2_128f_r3_simple, INistObjectIdentifiers.IdSha256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_shake_128s_r3_simple, INistObjectIdentifiers.IdShake256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_shake_128f_r3_simple, INistObjectIdentifiers.IdShake256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_sha2_192s_r3_simple, INistObjectIdentifiers.IdSha256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_sha2_192f_r3_simple, INistObjectIdentifiers.IdSha256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_shake_192s_r3_simple, INistObjectIdentifiers.IdShake256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_shake_192f_r3_simple, INistObjectIdentifiers.IdShake256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_sha2_256s_r3_simple, INistObjectIdentifiers.IdSha256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_sha2_256f_r3_simple, INistObjectIdentifiers.IdSha256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_shake_256s_r3_simple, INistObjectIdentifiers.IdShake256);
            DigestOids.Add(IBCObjectIdentifiers.sphincsPlus_shake_256f_r3_simple, INistObjectIdentifiers.IdShake256);

            DigestOids.Add(IBCObjectIdentifiers.falcon, INistObjectIdentifiers.IdShake256);
            DigestOids.Add(IBCObjectIdentifiers.falcon_512, INistObjectIdentifiers.IdShake256);
            DigestOids.Add(IBCObjectIdentifiers.falcon_1024, INistObjectIdentifiers.IdShake256);

            DigestOids.Add(IBCObjectIdentifiers.picnic_signature, INistObjectIdentifiers.IdShake256);
            DigestOids.Add(IBCObjectIdentifiers.picnic_with_sha512, INistObjectIdentifiers.IdSha512);
            DigestOids.Add(IBCObjectIdentifiers.picnic_with_sha3_512, INistObjectIdentifiers.IdSha3_512);
            DigestOids.Add(IBCObjectIdentifiers.picnic_with_shake256, INistObjectIdentifiers.IdShake256);

            //DigestOids.Add(GMObjectIdentifiers.sm2sign_with_rmd160, TeleTrusTObjectIdentifiers.RipeMD160);
            //DigestOids.Add(GMObjectIdentifiers.sm2sign_with_sha1, OiwObjectIdentifiers.IdSha1);
            //DigestOids.Add(GMObjectIdentifiers.sm2sign_with_sha224, NistObjectIdentifiers.IdSha224);
            DigestOids.Add(IGMObjectIdentifiers.sm2sign_with_sha256, INistObjectIdentifiers.IdSha256);
            //DigestOids.Add(GMObjectIdentifiers.sm2sign_with_sha384, NistObjectIdentifiers.IdSha384);
            //DigestOids.Add(GMObjectIdentifiers.sm2sign_with_sha512, NistObjectIdentifiers.IdSha512);
            DigestOids.Add(IGMObjectIdentifiers.sm2sign_with_sm3, IGMObjectIdentifiers.sm3);

            DigestOids.Add(IX509ObjectIdentifiers.id_RSASSA_PSS_SHAKE128, INistObjectIdentifiers.IdShake128);
            DigestOids.Add(IX509ObjectIdentifiers.id_RSASSA_PSS_SHAKE256, INistObjectIdentifiers.IdShake256);
            DigestOids.Add(IX509ObjectIdentifiers.id_ecdsa_with_shake128, INistObjectIdentifiers.IdShake128);
            DigestOids.Add(IX509ObjectIdentifiers.id_ecdsa_with_shake256, INistObjectIdentifiers.IdShake256);

            DigestOids.Add(IEdECObjectIdentifiers.id_Ed25519, INistObjectIdentifiers.IdSha512);
            //DigestOids.Add(EdECObjectIdentifiers.id_Ed448, NistObjectIdentifiers.IdShake256);

            DigestOids.Add(IPkcsObjectIdentifiers.IdAlgHssLmsHashsig, INistObjectIdentifiers.IdSha256);

            DigestNameToOids.Add("SHA-1", IOiwObjectIdentifiers.IdSha1);
            DigestNameToOids.Add("SHA-224", INistObjectIdentifiers.IdSha224);
            DigestNameToOids.Add("SHA-256", INistObjectIdentifiers.IdSha256);
            DigestNameToOids.Add("SHA-384", INistObjectIdentifiers.IdSha384);
            DigestNameToOids.Add("SHA-512", INistObjectIdentifiers.IdSha512);
            DigestNameToOids.Add("SHA-512-224", INistObjectIdentifiers.IdSha512_224);
            DigestNameToOids.Add("SHA-512/224", INistObjectIdentifiers.IdSha512_224);
            DigestNameToOids.Add("SHA-512(224)", INistObjectIdentifiers.IdSha512_224);
            DigestNameToOids.Add("SHA-512-256", INistObjectIdentifiers.IdSha512_256);
            DigestNameToOids.Add("SHA-512/256", INistObjectIdentifiers.IdSha512_256);
            DigestNameToOids.Add("SHA-512(256)", INistObjectIdentifiers.IdSha512_256);

            DigestNameToOids.Add("SHA1", IOiwObjectIdentifiers.IdSha1);
            DigestNameToOids.Add("SHA224", INistObjectIdentifiers.IdSha224);
            DigestNameToOids.Add("SHA256", INistObjectIdentifiers.IdSha256);
            DigestNameToOids.Add("SHA384", INistObjectIdentifiers.IdSha384);
            DigestNameToOids.Add("SHA512", INistObjectIdentifiers.IdSha512);
            DigestNameToOids.Add("SHA512-224", INistObjectIdentifiers.IdSha512_224);
            DigestNameToOids.Add("SHA512/224", INistObjectIdentifiers.IdSha512_224);
            DigestNameToOids.Add("SHA512(224)", INistObjectIdentifiers.IdSha512_224);
            DigestNameToOids.Add("SHA512-256", INistObjectIdentifiers.IdSha512_256);
            DigestNameToOids.Add("SHA512/256", INistObjectIdentifiers.IdSha512_256);
            DigestNameToOids.Add("SHA512(256)", INistObjectIdentifiers.IdSha512_256);

            DigestNameToOids.Add("SHA3-224", INistObjectIdentifiers.IdSha3_224);
            DigestNameToOids.Add("SHA3-256", INistObjectIdentifiers.IdSha3_256);
            DigestNameToOids.Add("SHA3-384", INistObjectIdentifiers.IdSha3_384);
            DigestNameToOids.Add("SHA3-512", INistObjectIdentifiers.IdSha3_512);

            DigestNameToOids.Add("SHAKE128", INistObjectIdentifiers.IdShake128);
            DigestNameToOids.Add("SHAKE256", INistObjectIdentifiers.IdShake256);
            DigestNameToOids.Add("SHAKE-128", INistObjectIdentifiers.IdShake128);
            DigestNameToOids.Add("SHAKE-256", INistObjectIdentifiers.IdShake256);

            DigestNameToOids.Add("GOST3411", ICryptoProObjectIdentifiers.GostR3411);
            DigestNameToOids.Add("GOST3411-2012-256", IRosstandartObjectIdentifiers.id_tc26_gost_3411_12_256);
            DigestNameToOids.Add("GOST3411-2012-512", IRosstandartObjectIdentifiers.id_tc26_gost_3411_12_512);

            DigestNameToOids.Add("MD2", IPkcsObjectIdentifiers.Md2);
            DigestNameToOids.Add("MD4", IPkcsObjectIdentifiers.Md4);
            DigestNameToOids.Add("MD5", IPkcsObjectIdentifiers.Md5);

            DigestNameToOids.Add("RIPEMD128", ITeleTrusTObjectIdentifiers.RipeMD128);
            DigestNameToOids.Add("RIPEMD160", ITeleTrusTObjectIdentifiers.RipeMD160);
            DigestNameToOids.Add("RIPEMD256", ITeleTrusTObjectIdentifiers.RipeMD256);

            DigestNameToOids.Add("SM3", IGMObjectIdentifiers.sm3);

            // IETF RFC 3370
            AddDigestAlgID(IOiwObjectIdentifiers.IdSha1, true);
            // IETF RFC 5754
            AddDigestAlgID(INistObjectIdentifiers.IdSha224, false);
            AddDigestAlgID(INistObjectIdentifiers.IdSha256, false);
            AddDigestAlgID(INistObjectIdentifiers.IdSha384, false);
            AddDigestAlgID(INistObjectIdentifiers.IdSha512, false);
            AddDigestAlgID(INistObjectIdentifiers.IdSha512_224, false);
            AddDigestAlgID(INistObjectIdentifiers.IdSha512_256, false);

            // NIST CSOR
            AddDigestAlgID(INistObjectIdentifiers.IdSha3_224, false);
            AddDigestAlgID(INistObjectIdentifiers.IdSha3_256, false);
            AddDigestAlgID(INistObjectIdentifiers.IdSha3_384, false);
            AddDigestAlgID(INistObjectIdentifiers.IdSha3_512, false);
            AddDigestAlgID(INistObjectIdentifiers.IdShake128, false);
            AddDigestAlgID(INistObjectIdentifiers.IdShake256, false);

            // RFC 4357
            AddDigestAlgID(ICryptoProObjectIdentifiers.GostR3411, true);

            // draft-deremin-rfc4491
            AddDigestAlgID(IRosstandartObjectIdentifiers.id_tc26_gost_3411_12_256, false);
            AddDigestAlgID(IRosstandartObjectIdentifiers.id_tc26_gost_3411_12_512, false);

            // IETF RFC 1319
            AddDigestAlgID(IPkcsObjectIdentifiers.Md2, true);
            // IETF RFC 1320
            AddDigestAlgID(IPkcsObjectIdentifiers.Md4, true);
            // IETF RFC 1321
            AddDigestAlgID(IPkcsObjectIdentifiers.Md5, true);

            // found no standard which specified the handle of AlgorithmIdentifier.parameters,
            // so let it as before.
            AddDigestAlgID(ITeleTrusTObjectIdentifiers.RipeMD128, true);
            AddDigestAlgID(ITeleTrusTObjectIdentifiers.RipeMD160, true);
            AddDigestAlgID(ITeleTrusTObjectIdentifiers.RipeMD256, true);

            /*
             * ML-DSA
             */
            foreach (MLDsaParameters mlDsa in MLDsaParameters.ByName.Values)
            {
                var preHashOid = mlDsa.PreHashOid;
                if (preHashOid != null)
                {
                    DigestOids.Add(mlDsa.Oid, preHashOid);
                }
            }

            /*
             * SLH-DSA
             */
            foreach (SlhDsaParameters slhDsa in SlhDsaParameters.ByName.Values)
            {
                var preHashOid = slhDsa.PreHashOid;
                if (preHashOid != null)
                {
                    DigestOids.Add(slhDsa.Oid, preHashOid);
                }
            }

            /*
             * Composite ML-DSA: each combination's pre-hash, as draft-ietf-lamps-cms-composite-sigs requires for
             * the SignerInfo digestAlgorithm. CMP also uses it for the certHash of a composite-signed certificate.
             */
            foreach (CompositeMLDsaParameters compositeMLDsa in CompositeMLDsaParameters.ByName.Values)
            {
                var preHashOid = DigestUtilities.GetObjectIdentifier(compositeMLDsa.PreHashAlgorithm);
                DigestOids.Add(compositeMLDsa.Oid, preHashOid);
            }
        }

        private static void AddDigestAlgID(DerObjectIdentifier oid, bool withNullParams) =>
            DigestOidToAlgIDs.Add(oid, new AlgorithmIdentifier(oid, withNullParams ? DerNull.Instance : null));

        protected DefaultDigestAlgorithmFinder()
        {
        }

        public virtual AlgorithmIdentifier Find(AlgorithmIdentifier signatureAlgorithm)
        {
            DerObjectIdentifier signatureOid = signatureAlgorithm.Algorithm;

            if (IEdECObjectIdentifiers.id_Ed448.Equals(signatureOid))
                return new AlgorithmIdentifier(INistObjectIdentifiers.IdShake256Len, DerInteger.ValueOf(512));

            DerObjectIdentifier digestOid;
            if (IPkcsObjectIdentifiers.IdRsassaPss.Equals(signatureOid))
            {
                digestOid = RsassaPssParameters.GetInstance(signatureAlgorithm.Parameters).HashAlgorithm.Algorithm;
            }
            else
            {
                digestOid = CollectionUtilities.GetValueOrNull(DigestOids, signatureOid);
            }

            return Find(digestOid);
        }

        public virtual AlgorithmIdentifier Find(DerObjectIdentifier digestOid)
        {
            if (digestOid == null)
                throw new ArgumentNullException(nameof(digestOid));

            if (DigestOidToAlgIDs.TryGetValue(digestOid, out var digestAlgorithm))
                return digestAlgorithm;

            return new AlgorithmIdentifier(digestOid);
        }

        public virtual AlgorithmIdentifier Find(string digestName)
        {
            if (DigestNameToOids.TryGetValue(digestName, out var digestOid) ||
                DerObjectIdentifier.TryFromID(digestName, out digestOid))
            {
                return Find(digestOid);
            }

            return null;
        }
    }
}
