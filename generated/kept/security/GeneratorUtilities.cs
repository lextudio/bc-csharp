using System;
using System.Collections.Generic;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.CryptoPro;
using Org.BouncyCastle.Asn1.EdEC;
using Org.BouncyCastle.Asn1.Iana;
using Org.BouncyCastle.Asn1.Kisa;
using Org.BouncyCastle.Asn1.Misc;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Nsri;
using Org.BouncyCastle.Asn1.Ntt;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Rosstandart;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Security
{
    /// <summary>
    /// Factory for symmetric key generators (<see cref="CipherKeyGenerator"/>) and asymmetric key pair
    /// generators (<see cref="IAsymmetricCipherKeyPairGenerator"/>), resolved by algorithm name or ASN.1 OID.
    /// </summary>
    /// <remarks>
    /// Names are matched case-insensitively. Symmetric generators are pre-configured with the algorithm's
    /// default key size; asymmetric generators are returned uninitialised — the caller must invoke
    /// <see cref="IAsymmetricCipherKeyPairGenerator.Init"/> with appropriate
    /// <see cref="KeyGenerationParameters"/> before generating a key pair.
    /// </remarks>
    public static class GeneratorUtilities
    {
        private static readonly IDictionary<string, string> KgAlgorithms =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private static readonly IDictionary<string, string> KpgAlgorithms =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private static readonly IDictionary<string, int> DefaultKeySizes =
            new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Canonical algorithm names whose <see cref="DefaultKeySizes"/> entry is a single fixed key length, as opposed
        /// to a nominal default for a variable-length cipher (RC2, RC4, CAST5, ...).
        /// </summary>
        /// <remarks>
        /// Only these may be used to bound a constant-time PKCS#1 v1.5 unwrap: a wrong length would corrupt a
        /// legitimate variable-length CEK. This is a deliberately conservative whitelist - anything absent is treated
        /// as "size not fixed" (see <see cref="TryGetFixedKeySize(string, out int)"/>), which fails safe rather than
        /// risking a wrong bound.
        /// </remarks>
        private static readonly HashSet<string> FixedKeySizeAlgorithms =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "AES128", "AES192", "AES256", "ARIA128", "ARIA192", "ARIA256", "CAMELLIA128", "CAMELLIA192",
                "CAMELLIA256", "DES", "DESEDE3", "IDEA", "SEED",
            };

        static GeneratorUtilities()
        {
            //
            // key generators.
            //
            AddKgAlgorithm("AES",
                "AESWRAP");
            AddKgAlgorithm("AES128",
                SecurityUtilities.WrongAes128,
                INistObjectIdentifiers.IdAes128Cbc,
                INistObjectIdentifiers.IdAes128Ccm,
                INistObjectIdentifiers.IdAes128Cfb,
                INistObjectIdentifiers.IdAes128Ecb,
                INistObjectIdentifiers.IdAes128Gcm,
                INistObjectIdentifiers.IdAes128Ofb,
                INistObjectIdentifiers.IdAes128Wrap,
                INistObjectIdentifiers.IdAes128WrapPad);
            AddKgAlgorithm("AES192",
                SecurityUtilities.WrongAes192,
                INistObjectIdentifiers.IdAes192Cbc,
                INistObjectIdentifiers.IdAes192Ccm,
                INistObjectIdentifiers.IdAes192Cfb,
                INistObjectIdentifiers.IdAes192Ecb,
                INistObjectIdentifiers.IdAes192Gcm,
                INistObjectIdentifiers.IdAes192Ofb,
                INistObjectIdentifiers.IdAes192Wrap,
                INistObjectIdentifiers.IdAes192WrapPad);
            AddKgAlgorithm("AES256",
                SecurityUtilities.WrongAes256,
                INistObjectIdentifiers.IdAes256Cbc,
                INistObjectIdentifiers.IdAes256Ccm,
                INistObjectIdentifiers.IdAes256Cfb,
                INistObjectIdentifiers.IdAes256Ecb,
                INistObjectIdentifiers.IdAes256Gcm,
                INistObjectIdentifiers.IdAes256Ofb,
                INistObjectIdentifiers.IdAes256Wrap,
                INistObjectIdentifiers.IdAes256WrapPad);
            AddKgAlgorithm("BLOWFISH",
                MiscObjectIdentifiers.cryptlib_algorithm_blowfish_CBC,
                // Keep the legacy OID: OpenSSL wrote bf-cbc with it, and still reads it (openssl/openssl#25289)
                MiscObjectIdentifiers.cryptlib_algorithm_blowfish_CBC_legacy);
            AddKgAlgorithm("CAMELLIA",
                "CAMELLIAWRAP");
            AddKgAlgorithm("ARIA");
            AddKgAlgorithm("ARIA128",
                INsriObjectIdentifiers.id_aria128_cbc,
                INsriObjectIdentifiers.id_aria128_ccm,
                INsriObjectIdentifiers.id_aria128_cfb,
                INsriObjectIdentifiers.id_aria128_ctr,
                INsriObjectIdentifiers.id_aria128_ecb,
                INsriObjectIdentifiers.id_aria128_gcm,
                INsriObjectIdentifiers.id_aria128_kw,
                INsriObjectIdentifiers.id_aria128_kwp,
                INsriObjectIdentifiers.id_aria128_ocb2,
                INsriObjectIdentifiers.id_aria128_ofb);
            AddKgAlgorithm("ARIA192",
                INsriObjectIdentifiers.id_aria192_cbc,
                INsriObjectIdentifiers.id_aria192_ccm,
                INsriObjectIdentifiers.id_aria192_cfb,
                INsriObjectIdentifiers.id_aria192_ctr,
                INsriObjectIdentifiers.id_aria192_ecb,
                INsriObjectIdentifiers.id_aria192_gcm,
                INsriObjectIdentifiers.id_aria192_kw,
                INsriObjectIdentifiers.id_aria192_kwp,
                INsriObjectIdentifiers.id_aria192_ocb2,
                INsriObjectIdentifiers.id_aria192_ofb);
            AddKgAlgorithm("ARIA256",
                INsriObjectIdentifiers.id_aria256_cbc,
                INsriObjectIdentifiers.id_aria256_ccm,
                INsriObjectIdentifiers.id_aria256_cfb,
                INsriObjectIdentifiers.id_aria256_ctr,
                INsriObjectIdentifiers.id_aria256_ecb,
                INsriObjectIdentifiers.id_aria256_gcm,
                INsriObjectIdentifiers.id_aria256_kw,
                INsriObjectIdentifiers.id_aria256_kwp,
                INsriObjectIdentifiers.id_aria256_ocb2,
                INsriObjectIdentifiers.id_aria256_ofb);
            AddKgAlgorithm("CAMELLIA128",
                INttObjectIdentifiers.IdCamellia128Cbc,
                INttObjectIdentifiers.IdCamellia128Wrap);
            AddKgAlgorithm("CAMELLIA192",
                INttObjectIdentifiers.IdCamellia192Cbc,
                INttObjectIdentifiers.IdCamellia192Wrap);
            AddKgAlgorithm("CAMELLIA256",
                INttObjectIdentifiers.IdCamellia256Cbc,
                INttObjectIdentifiers.IdCamellia256Wrap);
            AddKgAlgorithm("CAST5",
                MiscObjectIdentifiers.cast5CBC);
            AddKgAlgorithm("CAST6");
            AddKgAlgorithm("CHACHA");
            AddKgAlgorithm("CHACHA7539",
                "CHACHA20",
                "CHACHA20-POLY1305",
                IPkcsObjectIdentifiers.IdAlgAeadChaCha20Poly1305);
            AddKgAlgorithm("XCHACHA20",
                "XCHACHA20-POLY1305");
            AddKgAlgorithm("DES",
                IOiwObjectIdentifiers.DesCbc,
                IOiwObjectIdentifiers.DesCfb,
                IOiwObjectIdentifiers.DesEcb,
                IOiwObjectIdentifiers.DesOfb);
            AddKgAlgorithm("DESEDE",
                "DESEDEWRAP",
                "TDEA",
                IOiwObjectIdentifiers.DesEde);
            AddKgAlgorithm("DESEDE3",
                IPkcsObjectIdentifiers.DesEde3Cbc,
                IPkcsObjectIdentifiers.IdAlgCms3DesWrap);
            AddKgAlgorithm("GOST28147",
                "GOST",
                "GOST-28147",
                ICryptoProObjectIdentifiers.GostR28147Gcfb);
            AddKgAlgorithm("HC128");
            AddKgAlgorithm("HC256");
            AddKgAlgorithm("IDEA",
                MiscObjectIdentifiers.as_sys_sec_alg_ideaCBC);
            AddKgAlgorithm("NOEKEON");
            AddKgAlgorithm("RC2",
                IPkcsObjectIdentifiers.RC2Cbc,
                IPkcsObjectIdentifiers.IdAlgCmsRC2Wrap);
            AddKgAlgorithm("RC4",
                "ARC4",
                IPkcsObjectIdentifiers.rc4);
            AddKgAlgorithm("RC5",
                "RC5-32");
            AddKgAlgorithm("RC5-64");
            AddKgAlgorithm("RC6");
            AddKgAlgorithm("RIJNDAEL");
            AddKgAlgorithm("SALSA20");
            AddKgAlgorithm("SEED",
                IKisaObjectIdentifiers.IdNpkiAppCmsSeedWrap,
                IKisaObjectIdentifiers.IdSeedCbc);
            AddKgAlgorithm("SERPENT");
            AddKgAlgorithm("SKIPJACK");
            AddKgAlgorithm("SM4");
            AddKgAlgorithm("TEA");
            AddKgAlgorithm("THREEFISH-256");
            AddKgAlgorithm("THREEFISH-512");
            AddKgAlgorithm("THREEFISH-1024");
            AddKgAlgorithm("TNEPRES");
            AddKgAlgorithm("TWOFISH");
            AddKgAlgorithm("VMPC");
            AddKgAlgorithm("VMPC-KSA3");
            AddKgAlgorithm("XTEA");

            //
            // HMac key generators
            //
            AddHMacKeyGenerator("MD2");
            AddHMacKeyGenerator("MD4");
            AddHMacKeyGenerator("MD5",
                IIanaObjectIdentifiers.HmacMD5);
            AddHMacKeyGenerator("SHA1",
                IPkcsObjectIdentifiers.IdHmacWithSha1,
                IIanaObjectIdentifiers.HmacSha1);
            AddHMacKeyGenerator("SHA224",
                IPkcsObjectIdentifiers.IdHmacWithSha224);
            AddHMacKeyGenerator("SHA256",
                IPkcsObjectIdentifiers.IdHmacWithSha256);
            AddHMacKeyGenerator("SHA384",
                IPkcsObjectIdentifiers.IdHmacWithSha384);
            AddHMacKeyGenerator("SHA512",
                IPkcsObjectIdentifiers.IdHmacWithSha512);
            AddHMacKeyGenerator("SHA512/224",
                IPkcsObjectIdentifiers.IdHmacWithSha512_224);
            AddHMacKeyGenerator("SHA512-224");
            AddHMacKeyGenerator("SHA512/256",
                IPkcsObjectIdentifiers.IdHmacWithSha512_256);
            AddHMacKeyGenerator("SHA512-256");
            AddHMacKeyGenerator("KECCAK224");
            AddHMacKeyGenerator("KECCAK256");
            AddHMacKeyGenerator("KECCAK288");
            AddHMacKeyGenerator("KECCAK384");
            AddHMacKeyGenerator("KECCAK512");
            AddHMacKeyGenerator("SHA3-224",
                INistObjectIdentifiers.IdHMacWithSha3_224);
            AddHMacKeyGenerator("SHA3-256",
                INistObjectIdentifiers.IdHMacWithSha3_256);
            AddHMacKeyGenerator("SHA3-384",
                INistObjectIdentifiers.IdHMacWithSha3_384);
            AddHMacKeyGenerator("SHA3-512",
                INistObjectIdentifiers.IdHMacWithSha3_512);
            AddHMacKeyGenerator("RIPEMD128");
            AddHMacKeyGenerator("RIPEMD160",
                IIanaObjectIdentifiers.HmacRipeMD160);
            AddHMacKeyGenerator("TIGER",
                IIanaObjectIdentifiers.HmacTiger);
            AddHMacKeyGenerator("GOST3411-2012-256",
                IRosstandartObjectIdentifiers.id_tc26_hmac_gost_3411_12_256);
            AddHMacKeyGenerator("GOST3411-2012-512",
                IRosstandartObjectIdentifiers.id_tc26_hmac_gost_3411_12_512);

            //
            // key pair generators.
            //
            AddKpgAlgorithm("DH",
                "DIFFIEHELLMAN");
            AddKpgAlgorithm("DSA");
            AddKpgAlgorithm("EC",
                IX9ObjectIdentifiers.DHSinglePassStdDHSha1KdfScheme,
                ISecObjectIdentifiers.dhSinglePass_stdDH_sha224kdf_scheme,
                ISecObjectIdentifiers.dhSinglePass_stdDH_sha256kdf_scheme,
                ISecObjectIdentifiers.dhSinglePass_stdDH_sha384kdf_scheme,
                ISecObjectIdentifiers.dhSinglePass_stdDH_sha512kdf_scheme,
                IX9ObjectIdentifiers.DHSinglePassCofactorDHSha1KdfScheme,
                ISecObjectIdentifiers.dhSinglePass_cofactorDH_sha224kdf_scheme,
                ISecObjectIdentifiers.dhSinglePass_cofactorDH_sha256kdf_scheme,
                ISecObjectIdentifiers.dhSinglePass_cofactorDH_sha384kdf_scheme,
                ISecObjectIdentifiers.dhSinglePass_cofactorDH_sha512kdf_scheme);
            AddKpgAlgorithm("ECDH",
                "ECIES");
            AddKpgAlgorithm("ECDHC");
            AddKpgAlgorithm("ECMQV",
                IX9ObjectIdentifiers.MqvSinglePassSha1KdfScheme,
                ISecObjectIdentifiers.mqvSinglePass_sha224kdf_scheme,
                ISecObjectIdentifiers.mqvSinglePass_sha256kdf_scheme,
                ISecObjectIdentifiers.mqvSinglePass_sha384kdf_scheme,
                ISecObjectIdentifiers.mqvSinglePass_sha512kdf_scheme);
            AddKpgAlgorithm("ECDSA");
            AddKpgAlgorithm("ECGOST3410",
                "ECGOST-3410",
                "GOST-3410-2001");
            AddKpgAlgorithm("ECGOST3410-2012",
                "GOST-3410-2012");
            AddKpgAlgorithm("Ed25519",
                "Ed25519ctx",
                "Ed25519ph",
                IEdECObjectIdentifiers.id_Ed25519);
            AddKpgAlgorithm("Ed448",
                "Ed448ph",
                IEdECObjectIdentifiers.id_Ed448);
            AddKpgAlgorithm("ELGAMAL");
            AddKpgAlgorithm("GOST3410",
                "GOST-3410",
                "GOST-3410-94");
            AddKpgAlgorithm("ML-DSA");
            AddKpgAlgorithm("ML-KEM");
            AddKpgAlgorithm("RSA",
                IPkcsObjectIdentifiers.RsaEncryption);
            AddKpgAlgorithm("RSASSA-PSS");
            AddKpgAlgorithm("SLH-DSA");
            AddKpgAlgorithm("X25519",
                IEdECObjectIdentifiers.id_X25519);
            AddKpgAlgorithm("X448",
                IEdECObjectIdentifiers.id_X448);

            /*
             * Composite ML-DSA: each combination is its own algorithm, with its own OID.
             */
            foreach (CompositeMLDsaParameters compositeMLDsa in CompositeMLDsaParameters.ByName.Values)
            {
                AddKpgAlgorithm(compositeMLDsa.Name, compositeMLDsa.Oid);
            }

            AddDefaultKeySizeEntries(64, "DES");
            AddDefaultKeySizeEntries(80, "SKIPJACK");
            AddDefaultKeySizeEntries(128, "AES128", "ARIA128", "BLOWFISH", "CAMELLIA128", "CAST5", "CHACHA", "DESEDE",
                "HC128", "HMACMD2", "HMACMD4", "HMACMD5", "HMACRIPEMD128", "IDEA", "NOEKEON",
                "RC2", "RC4", "RC5", "SALSA20", "SEED", "SM4", "TEA", "XTEA", "VMPC", "VMPC-KSA3");
            AddDefaultKeySizeEntries(160, "HMACRIPEMD160", "HMACSHA1");
            AddDefaultKeySizeEntries(192, "AES", "AES192", "ARIA192", "CAMELLIA192", "DESEDE3", "HMACTIGER",
                "RIJNDAEL", "SERPENT", "TNEPRES");
            AddDefaultKeySizeEntries(224, "HMACSHA3-224", "HMACKECCAK224", "HMACSHA224", "HMACSHA512/224",
                "HMACSHA512-224");
            AddDefaultKeySizeEntries(256, "AES256", "ARIA", "ARIA256", "CAMELLIA", "CAMELLIA256", "CAST6",
                "CHACHA7539", "GOST28147", "HC256", "HMACGOST3411-2012-256", "HMACSHA3-256", "HMACKECCAK256",
                "HMACSHA256", "HMACSHA512/256", "HMACSHA512-256", "RC5-64", "RC6", "THREEFISH-256", "TWOFISH",
                "XCHACHA20");
            AddDefaultKeySizeEntries(288, "HMACKECCAK288");
            AddDefaultKeySizeEntries(384, "HMACSHA3-384", "HMACKECCAK384", "HMACSHA384");
            AddDefaultKeySizeEntries(512, "HMACGOST3411-2012-512", "HMACSHA3-512", "HMACKECCAK512", "HMACSHA512",
                "THREEFISH-512");
            AddDefaultKeySizeEntries(1024, "THREEFISH-1024");
        }

        private static void AddDefaultKeySizeEntries(int size, params string[] algorithms)
        {
            foreach (string algorithm in algorithms)
            {
                DefaultKeySizes.Add(algorithm, size);
            }
        }

        private static void AddKgAlgorithm(string canonicalName, params object[] aliases)
        {
            KgAlgorithms[canonicalName] = canonicalName;

            foreach (object alias in aliases)
            {
                KgAlgorithms[alias.ToString()] = canonicalName;
            }
        }

        private static void AddKpgAlgorithm(string canonicalName, params object[] aliases)
        {
            KpgAlgorithms[canonicalName] = canonicalName;

            foreach (object alias in aliases)
            {
                KpgAlgorithms[alias.ToString()] = canonicalName;
            }
        }

        private static void AddHMacKeyGenerator(string algorithm, params object[] aliases)
        {
            string mainName = "HMAC" + algorithm;

            KgAlgorithms[mainName] = mainName;
            KgAlgorithms["HMAC-" + algorithm] = mainName;
            KgAlgorithms["HMAC/" + algorithm] = mainName;

            foreach (object alias in aliases)
            {
                KgAlgorithms[alias.ToString()] = mainName;
            }
        }

        // TODO Consider making this public
        internal static string GetCanonicalKeyGeneratorAlgorithm(string algorithm)
        {
            return CollectionUtilities.GetValueOrNull(KgAlgorithms, algorithm);
        }

        // TODO Consider making this public
        internal static string GetCanonicalKeyPairGeneratorAlgorithm(string algorithm)
        {
            return CollectionUtilities.GetValueOrNull(KpgAlgorithms, algorithm);
        }

        /// <summary>Resolve a <see cref="CipherKeyGenerator"/> for the given symmetric algorithm OID.</summary>
        public static CipherKeyGenerator GetKeyGenerator(DerObjectIdentifier oid)
        {
            return GetKeyGenerator(oid.Id);
        }

        /// <summary>
        /// Resolve a <see cref="CipherKeyGenerator"/> for the named symmetric algorithm (e.g. <c>"AES"</c>,
        /// <c>"DESede"</c>, <c>"ChaCha20"</c>), pre-configured with the algorithm's default key size.
        /// </summary>
        /// <exception cref="SecurityUtilityException">If the algorithm is not recognised or has no default
        /// key size.</exception>
        public static CipherKeyGenerator GetKeyGenerator(string algorithm)
        {
            string canonicalName = GetCanonicalKeyGeneratorAlgorithm(algorithm);

            if (canonicalName == null)
                throw new SecurityUtilityException("KeyGenerator " + algorithm + " not recognised.");

            int defaultKeySize = FindDefaultKeySize(canonicalName);
            if (defaultKeySize == -1)
                throw new SecurityUtilityException("KeyGenerator " + algorithm
                    + " (" + canonicalName + ") not supported.");

            if (canonicalName == "DES")
                return new DesKeyGenerator(defaultKeySize);

            if (canonicalName == "DESEDE" || canonicalName == "DESEDE3")
                return new DesEdeKeyGenerator(defaultKeySize);

            return new CipherKeyGenerator(defaultKeySize);
        }

        /// <summary>Resolve an <see cref="IAsymmetricCipherKeyPairGenerator"/> for the given algorithm OID.</summary>
        public static IAsymmetricCipherKeyPairGenerator GetKeyPairGenerator(DerObjectIdentifier oid)
        {
            return GetKeyPairGenerator(oid.Id);
        }

        /// <summary>
        /// Resolve an <see cref="IAsymmetricCipherKeyPairGenerator"/> for the named asymmetric algorithm
        /// (e.g. <c>"RSA"</c>, <c>"ECDSA"</c>, <c>"Ed25519"</c>, <c>"DH"</c>).
        /// </summary>
        /// <exception cref="SecurityUtilityException">If the algorithm is not recognised.</exception>
        public static IAsymmetricCipherKeyPairGenerator GetKeyPairGenerator(string algorithm)
        {
            string canonicalName = GetCanonicalKeyPairGeneratorAlgorithm(algorithm);

            if (canonicalName == null)
                throw new SecurityUtilityException("KeyPairGenerator " + algorithm + " not recognised.");

            if (canonicalName == "DH")
                return new DHKeyPairGenerator();

            if (canonicalName == "DSA")
                return new DsaKeyPairGenerator();

            // "EC", "ECDH", "ECDHC", "ECDSA", "ECGOST3410", "ECGOST3410-2012", "ECMQV"
            if (Platform.StartsWith(canonicalName, "EC"))
                return new ECKeyPairGenerator(canonicalName);

            if (canonicalName == "Ed25519")
                return new Ed25519KeyPairGenerator();

            if (canonicalName == "Ed448")
                return new Ed448KeyPairGenerator();

            if (canonicalName == "ELGAMAL")
                return new ElGamalKeyPairGenerator();

            if (canonicalName == "GOST3410")
                return new Gost3410KeyPairGenerator();

            if (CompositeMLDsaParameters.ByName.TryGetValue(canonicalName,
                out CompositeMLDsaParameters compositeMLDsaParameters))
            {
                return new CompositeMLDsaKeyPairGenerator(compositeMLDsaParameters);
            }

            if (canonicalName == "ML-DSA")
                return new MLDsaKeyPairGenerator();

            if (canonicalName == "ML-KEM")
                return new MLKemKeyPairGenerator();

            if (canonicalName == "RSA" || canonicalName == "RSASSA-PSS")
                return new RsaKeyPairGenerator();

            if (canonicalName == "SLH-DSA")
                return new SlhDsaKeyPairGenerator();

            if (canonicalName == "X25519")
                return new X25519KeyPairGenerator();

            if (canonicalName == "X448")
                return new X448KeyPairGenerator();

            throw new SecurityUtilityException("KeyPairGenerator " + algorithm
                + " (" + canonicalName + ") not supported.");
        }

        internal static int GetDefaultKeySize(DerObjectIdentifier oid)
        {
            return GetDefaultKeySize(oid.Id);
        }

        internal static int GetDefaultKeySize(string algorithm)
        {
            string canonicalName = GetCanonicalKeyGeneratorAlgorithm(algorithm);

            if (canonicalName == null)
                throw new SecurityUtilityException("KeyGenerator " + algorithm + " not recognised.");

            int defaultKeySize = FindDefaultKeySize(canonicalName);
            if (defaultKeySize == -1)
                throw new SecurityUtilityException("KeyGenerator " + algorithm
                    + " (" + canonicalName + ") not supported.");

            return defaultKeySize;
        }

        /// <summary>
        /// Return the key size in bits for the given algorithm, but only when that algorithm has a single fixed key
        /// length (a variable-length cipher returns <c>false</c> even though it has a nominal default size).
        /// </summary>
        internal static bool TryGetFixedKeySize(string algorithm, out int keySize)
        {
            string canonicalName = GetCanonicalKeyGeneratorAlgorithm(algorithm);
            if (canonicalName != null &&
                FixedKeySizeAlgorithms.Contains(canonicalName) &&
                DefaultKeySizes.TryGetValue(canonicalName, out keySize))
            {
                return true;
            }

            keySize = -1;
            return false;
        }

        private static int FindDefaultKeySize(string canonicalName)
        {
            return DefaultKeySizes.TryGetValue(canonicalName, out int keySize) ? keySize : -1;
        }
    }
}
