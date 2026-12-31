using System;
using System.Collections.Generic;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.CryptoPro;
using Org.BouncyCastle.Asn1.Kisa;
using Org.BouncyCastle.Asn1.Misc;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Nsri;
using Org.BouncyCastle.Asn1.Ntt;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Security
{
    /// <summary>
    /// Helpers for building <see cref="ICipherParameters"/> values: creating algorithm-appropriate
    /// <see cref="KeyParameter"/> instances, decoding ASN.1 algorithm parameters into IV-bearing
    /// <see cref="ICipherParameters"/>, generating random IV/parameter blocks, and wrapping/unwrapping
    /// <see cref="ParametersWithRandom"/> / <see cref="ParametersWithContext"/> envelopes.
    /// </summary>
    /// <remarks>
    /// Algorithm names are resolved through <see cref="GetCanonicalAlgorithmName"/> and matched
    /// case-insensitively. DES, DES-EDE and RC2 receive their dedicated parameter subclasses with parity
    /// enforcement; other algorithms get a plain <see cref="KeyParameter"/>.
    /// </remarks>
    public static class ParameterUtilities
    {
        private static readonly Dictionary<string, string> Algorithms =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, int> BasicIVSizes =
            new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        static ParameterUtilities()
        {
            AddAlgorithm("AES",
                "AESWRAP");
            AddAlgorithm("AES128",
                SecurityUtilities.WrongAes128,
                INistObjectIdentifiers.IdAes128Cbc,
                INistObjectIdentifiers.IdAes128Ccm,
                INistObjectIdentifiers.IdAes128Cfb,
                INistObjectIdentifiers.IdAes128Ecb,
                INistObjectIdentifiers.IdAes128Gcm,
                INistObjectIdentifiers.IdAes128Ofb,
                INistObjectIdentifiers.IdAes128Wrap,
                INistObjectIdentifiers.IdAes128WrapPad);
            AddAlgorithm("AES192",
                SecurityUtilities.WrongAes192,
                INistObjectIdentifiers.IdAes192Cbc,
                INistObjectIdentifiers.IdAes192Ccm,
                INistObjectIdentifiers.IdAes192Cfb,
                INistObjectIdentifiers.IdAes192Ecb,
                INistObjectIdentifiers.IdAes192Gcm,
                INistObjectIdentifiers.IdAes192Ofb,
                INistObjectIdentifiers.IdAes192Wrap,
                INistObjectIdentifiers.IdAes192WrapPad);
            AddAlgorithm("AES256",
                SecurityUtilities.WrongAes256,
                INistObjectIdentifiers.IdAes256Cbc,
                INistObjectIdentifiers.IdAes256Ccm,
                INistObjectIdentifiers.IdAes256Cfb,
                INistObjectIdentifiers.IdAes256Ecb,
                INistObjectIdentifiers.IdAes256Gcm,
                INistObjectIdentifiers.IdAes256Ofb,
                INistObjectIdentifiers.IdAes256Wrap,
                INistObjectIdentifiers.IdAes256WrapPad);
            AddAlgorithm("ARIA");
            AddAlgorithm("ARIA128",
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
            AddAlgorithm("ARIA192",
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
            AddAlgorithm("ARIA256",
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
            AddAlgorithm("BLOWFISH",
                MiscObjectIdentifiers.cryptlib_algorithm_blowfish_CBC,
                // Keep the legacy OID: OpenSSL wrote bf-cbc with it, and still reads it (openssl/openssl#25289)
                MiscObjectIdentifiers.cryptlib_algorithm_blowfish_CBC_legacy);
            AddAlgorithm("CAMELLIA",
                "CAMELLIAWRAP");
            AddAlgorithm("CAMELLIA128",
                INttObjectIdentifiers.IdCamellia128Cbc,
                INttObjectIdentifiers.IdCamellia128Wrap);
            AddAlgorithm("CAMELLIA192",
                INttObjectIdentifiers.IdCamellia192Cbc,
                INttObjectIdentifiers.IdCamellia192Wrap);
            AddAlgorithm("CAMELLIA256",
                INttObjectIdentifiers.IdCamellia256Cbc,
                INttObjectIdentifiers.IdCamellia256Wrap);
            AddAlgorithm("CAST5",
                MiscObjectIdentifiers.cast5CBC);
            AddAlgorithm("CAST6");
            AddAlgorithm("CHACHA");
            AddAlgorithm("CHACHA7539",
                "CHACHA20",
                "CHACHA20-POLY1305",
                IPkcsObjectIdentifiers.IdAlgAeadChaCha20Poly1305);
            AddAlgorithm("XCHACHA20",
                "XCHACHA20-POLY1305");
            AddAlgorithm("DES",
                IOiwObjectIdentifiers.DesCbc,
                IOiwObjectIdentifiers.DesCfb,
                IOiwObjectIdentifiers.DesEcb,
                IOiwObjectIdentifiers.DesOfb);
            AddAlgorithm("DESEDE",
                "DESEDEWRAP",
                "TDEA",
                IOiwObjectIdentifiers.DesEde,
                IPkcsObjectIdentifiers.IdAlgCms3DesWrap);
            AddAlgorithm("DESEDE3",
                IPkcsObjectIdentifiers.DesEde3Cbc);
            AddAlgorithm("GOST28147",
                "GOST",
                "GOST-28147",
                ICryptoProObjectIdentifiers.GostR28147Gcfb);
            AddAlgorithm("HC128");
            AddAlgorithm("HC256");
            AddAlgorithm("IDEA",
                MiscObjectIdentifiers.as_sys_sec_alg_ideaCBC);
            AddAlgorithm("NOEKEON");
            AddAlgorithm("RC2",
                IPkcsObjectIdentifiers.RC2Cbc,
                IPkcsObjectIdentifiers.IdAlgCmsRC2Wrap);
            AddAlgorithm("RC4",
                "ARC4",
                IPkcsObjectIdentifiers.rc4);
            AddAlgorithm("RC5",
                "RC5-32");
            AddAlgorithm("RC5-64");
            AddAlgorithm("RC6");
            AddAlgorithm("RIJNDAEL");
            AddAlgorithm("SALSA20");
            AddAlgorithm("SEED",
                IKisaObjectIdentifiers.IdNpkiAppCmsSeedWrap,
                IKisaObjectIdentifiers.IdSeedCbc);
            AddAlgorithm("SERPENT");
            AddAlgorithm("SKIPJACK");
            AddAlgorithm("SM4");
            AddAlgorithm("TEA");
            AddAlgorithm("THREEFISH-256");
            AddAlgorithm("THREEFISH-512");
            AddAlgorithm("THREEFISH-1024");
            AddAlgorithm("TNEPRES");
            AddAlgorithm("TWOFISH");
            AddAlgorithm("VMPC");
            AddAlgorithm("VMPC-KSA3");
            AddAlgorithm("XTEA");

            AddBasicIVSizeEntries(8, "BLOWFISH", "CHACHA", "DES", "DESEDE", "DESEDE3", "SALSA20");
            AddBasicIVSizeEntries(12, "CHACHA7539");
            AddBasicIVSizeEntries(16, "AES", "AES128", "AES192", "AES256", "ARIA", "ARIA128", "ARIA192", "ARIA256",
                "CAMELLIA", "CAMELLIA128", "CAMELLIA192", "CAMELLIA256", "NOEKEON", "SEED", "SM4");
            AddBasicIVSizeEntries(24, "XCHACHA20");

            // TODO These algorithms support an IV
            // but JCE doesn't seem to provide an AlgorithmParametersGenerator for them
            // "RIJNDAEL", "SKIPJACK", "TWOFISH"
        }

        private static void AddAlgorithm(string canonicalName, params object[] aliases)
        {
            Algorithms[canonicalName] = canonicalName;

            foreach (object alias in aliases)
            {
                Algorithms[alias.ToString()] = canonicalName;
            }
        }

        private static void AddBasicIVSizeEntries(int size, params string[] algorithms)
        {
            foreach (string algorithm in algorithms)
            {
                BasicIVSizes.Add(algorithm, size);
            }
        }

        /// <summary>
        /// Returns the canonical algorithm name for the given alias or OID string, or <c>null</c> if the
        /// algorithm is not recognised.
        /// </summary>
        public static string GetCanonicalAlgorithmName(string algorithm)
        {
            return CollectionUtilities.GetValueOrNull(Algorithms, algorithm);
        }

        /// <summary>
        /// Build a <see cref="KeyParameter"/> for the algorithm identified by <paramref name="algOid"/>.
        /// </summary>
        public static KeyParameter CreateKeyParameter(DerObjectIdentifier algOid, byte[] keyBytes)
        {
            return CreateKeyParameter(algOid.Id, keyBytes, 0, keyBytes.Length);
        }

        /// <summary>Build a <see cref="KeyParameter"/> for the named algorithm.</summary>
        public static KeyParameter CreateKeyParameter(string algorithm, byte[] keyBytes)
        {
            return CreateKeyParameter(algorithm, keyBytes, 0, keyBytes.Length);
        }

        /// <summary>Build a <see cref="KeyParameter"/> from a slice of <paramref name="keyBytes"/>.</summary>
        public static KeyParameter CreateKeyParameter(DerObjectIdentifier algOid, byte[] keyBytes, int offset,
            int length)
        {
            return CreateKeyParameter(algOid.Id, keyBytes, offset, length);
        }

        /// <summary>
        /// Build a <see cref="KeyParameter"/> from a slice of <paramref name="keyBytes"/>. DES / DES-EDE / RC2
        /// keys are returned as their dedicated parameter subclasses; all other algorithms get a plain
        /// <see cref="KeyParameter"/>.
        /// </summary>
        /// <exception cref="ArgumentNullException">If <paramref name="algorithm"/> is <c>null</c>.</exception>
        /// <exception cref="SecurityUtilityException">If the algorithm is not recognised.</exception>
        public static KeyParameter CreateKeyParameter(string algorithm, byte[] keyBytes, int offset, int length)
        {
            if (algorithm == null)
                throw new ArgumentNullException(nameof(algorithm));

            string canonical = GetCanonicalAlgorithmName(algorithm);

            if (canonical == null)
                throw new SecurityUtilityException("Algorithm " + algorithm + " not recognised.");

            if (canonical == "DES")
                return new DesParameters(keyBytes, offset, length);

            if (canonical == "DESEDE" || canonical == "DESEDE3")
                return new DesEdeParameters(keyBytes, offset, length);

            if (canonical == "RC2")
                return new RC2Parameters(keyBytes, offset, length);

            return new KeyParameter(keyBytes, offset, length);
        }

        /// <summary>
        /// Combine a key with ASN.1-encoded algorithm parameters, returning the appropriate
        /// <see cref="ICipherParameters"/> envelope (e.g. <see cref="ParametersWithIV"/> or
        /// <see cref="AeadParameters"/> for AES-GCM/CCM).
        /// </summary>
        public static ICipherParameters GetCipherParameters(DerObjectIdentifier algOid, ICipherParameters key,
            Asn1Object asn1Params)
        {
            return GetCipherParameters(algOid.Id, key, asn1Params);
        }

        /// <summary>
        /// Combine a key with ASN.1-encoded algorithm parameters for the named algorithm. See the OID
        /// overload.
        /// </summary>
        /// <exception cref="ArgumentException">If <paramref name="key"/> cannot supply the data required by
        /// an AEAD mode, or the parameters block cannot be parsed.</exception>
        /// <exception cref="SecurityUtilityException">If the algorithm is not recognised.</exception>
        public static ICipherParameters GetCipherParameters(string algorithm, ICipherParameters key,
            Asn1Object asn1Params)
        {
            if (algorithm == null)
                throw new ArgumentNullException(nameof(algorithm));

            if (DerObjectIdentifier.TryFromID(algorithm, out var algOid))
            {
                if (algOid.On(INistObjectIdentifiers.Aes))
                {
                    if (INistObjectIdentifiers.IdAes128Gcm.Equals(algOid) ||
                        INistObjectIdentifiers.IdAes192Gcm.Equals(algOid) ||
                        INistObjectIdentifiers.IdAes256Gcm.Equals(algOid))
                    {
                        if (!(key is KeyParameter keyParameter))
                            throw new ArgumentException("key data must be accessible for GCM operation");

                        var gcmParameters = GcmParameters.GetInstance(asn1Params);

                        return new AeadParameters(keyParameter, gcmParameters.IcvLen * 8, gcmParameters.GetNonce());
                    }

                    if (INistObjectIdentifiers.IdAes128Ccm.Equals(algOid) ||
                        INistObjectIdentifiers.IdAes192Ccm.Equals(algOid) ||
                        INistObjectIdentifiers.IdAes256Ccm.Equals(algOid))
                    {
                        if (!(key is KeyParameter keyParameter))
                            throw new ArgumentException("key data must be accessible for CCM operation");

                        var ccmParameters = Asn1.Cms.CcmParameters.GetInstance(asn1Params);

                        return new AeadParameters(keyParameter, ccmParameters.IcvLen * 8, ccmParameters.Nonce);
                    }
                }
            }

            string canonical = GetCanonicalAlgorithmName(algorithm);

            if (canonical == null)
                throw new SecurityUtilityException("Algorithm " + algorithm + " not recognised.");

            Asn1OctetString iv = null;

            try
            {
                // TODO These algorithms support an IV
                // but JCE doesn't seem to provide an AlgorithmParametersGenerator for them
                // "RIJNDAEL", "SKIPJACK", "TWOFISH"

                int basicIVKeySize = FindBasicIVSize(canonical);
                if (basicIVKeySize != -1
                    || canonical == "RIJNDAEL" || canonical == "SKIPJACK" || canonical == "TWOFISH")
                {
                    iv = Asn1OctetString.GetInstance(asn1Params);
                }
                else if (canonical == "CAST5")
                {
                    iv = Cast5CbcParameters.GetInstance(asn1Params).IV;
                }
                else if (canonical == "IDEA")
                {
                    iv = IdeaCbcPar.GetInstance(asn1Params).IV;
                }
                else if (canonical == "RC2")
                {
                    iv = RC2CbcParameter.GetInstance(asn1Params).IV;
                }
            }
            catch (Exception e)
            {
                throw new ArgumentException("Could not process ASN.1 parameters", e);
            }

            if (iv != null)
            {
                return new ParametersWithIV(key, iv.GetOctets());
            }

            throw new SecurityUtilityException("Algorithm " + algorithm + " not recognised.");
        }

        /// <summary>
        /// Generate a fresh ASN.1-encoded algorithm parameters block (typically a random IV) for the
        /// algorithm identified by <paramref name="algID"/>.
        /// </summary>
        public static Asn1Encodable GenerateParameters(DerObjectIdentifier algID, SecureRandom random)
        {
            return GenerateParameters(algID.Id, random);
        }

        /// <summary>
        /// Generate a fresh ASN.1-encoded algorithm parameters block for the named algorithm. CAST5, IDEA and
        /// RC2 receive their dedicated parameter structures; other IV-based algorithms get a plain
        /// <see cref="Asn1OctetString"/> containing the IV.
        /// </summary>
        /// <exception cref="ArgumentNullException">If <paramref name="algorithm"/> is <c>null</c>.</exception>
        /// <exception cref="SecurityUtilityException">If the algorithm is not recognised or has no
        /// parameter generator.</exception>
        public static Asn1Encodable GenerateParameters(string algorithm, SecureRandom random)
        {
            if (algorithm == null)
                throw new ArgumentNullException("algorithm");

            string canonical = GetCanonicalAlgorithmName(algorithm);

            if (canonical == null)
                throw new SecurityUtilityException("Algorithm " + algorithm + " not recognised.");

            // TODO These algorithms support an IV
            // but JCE doesn't seem to provide an AlgorithmParametersGenerator for them
            // "RIJNDAEL", "SKIPJACK", "TWOFISH"

            int basicIVKeySize = FindBasicIVSize(canonical);
            if (basicIVKeySize != -1)
                return CreateIVOctetString(random, basicIVKeySize);

            if (canonical == "CAST5")
                return new Cast5CbcParameters(CreateIV(random, 8), 128);

            if (canonical == "IDEA")
                return new IdeaCbcPar(CreateIV(random, 8));

            if (canonical == "RC2")
                return new RC2CbcParameter(CreateIV(random, 8));

            throw new SecurityUtilityException("Algorithm " + algorithm + " not recognised.");
        }

        /// <summary>
        /// Unwrap a <see cref="ParametersWithContext"/> envelope, returning the inner parameters and copying the
        /// context bytes out via <paramref name="context"/>. If the envelope is absent, <paramref name="context"/>
        /// is set to <c>null</c> and the input is returned unchanged.
        /// </summary>
        /// <param name="cipherParameters">Parameters to inspect.</param>
        /// <param name="minLen">Minimum permitted context length, inclusive.</param>
        /// <param name="maxLen">Maximum permitted context length, inclusive.</param>
        /// <param name="context">Receives the context bytes, or <c>null</c> if no envelope is present.</param>
        /// <exception cref="ArgumentOutOfRangeException">If the context length falls outside
        /// [<paramref name="minLen"/>, <paramref name="maxLen"/>].</exception>
        public static ICipherParameters GetContext(ICipherParameters cipherParameters, int minLen, int maxLen,
            out byte[] context)
        {
            if (cipherParameters is ParametersWithContext withContext)
            {
                int len = withContext.ContextLength;
                if (len < minLen || len > maxLen)
                {
                    var message = $"Context length must be in range [{minLen}, {maxLen}]";
                    throw new ArgumentOutOfRangeException(nameof(cipherParameters), len, message);
                }

                context = withContext.Context;
                return withContext.Parameters;
            }

            context = null;
            return cipherParameters;
        }

        /// <summary>
        /// Unwrap a <see cref="ParametersWithRandom"/> envelope, returning the inner parameters and exposing the
        /// attached <see cref="SecureRandom"/> via <paramref name="random"/>. If the envelope is absent,
        /// <paramref name="random"/> is set to <c>null</c> and the input is returned unchanged.
        /// </summary>
        public static ICipherParameters GetRandom(ICipherParameters cipherParameters, out SecureRandom random)
        {
            if (cipherParameters is ParametersWithRandom withRandom)
            {
                random = withRandom.Random;
                return withRandom.Parameters;
            }

            random = null;
            return cipherParameters;
        }

        /// <summary>
        /// Unwrap a <see cref="ParametersWithUkm"/> envelope, returning the inner parameters and copying the
        /// UKM bytes out via <paramref name="ukm"/>. If the envelope is absent, <paramref name="ukm"/>
        /// is set to <c>null</c> and the input is returned unchanged.
        /// </summary>
        /// <param name="cipherParameters">Parameters to inspect.</param>
        /// <param name="ukm">Receives the UKM bytes, or <c>null</c> if no envelope is present.</param>
        public static ICipherParameters GetUkm(ICipherParameters cipherParameters, out byte[] ukm)
        {
            if (cipherParameters is ParametersWithUkm withUkm)
            {
                ukm = withUkm.Ukm;
                return withUkm.Parameters;
            }

            ukm = null;
            return cipherParameters;
        }

        /// <summary>
        /// Strip any <see cref="ParametersWithRandom"/> envelope and return the inner parameters; otherwise return
        /// the input unchanged.
        /// </summary>
        public static ICipherParameters IgnoreRandom(ICipherParameters cipherParameters)
        {
            if (cipherParameters is ParametersWithRandom withRandom)
                return withRandom.Parameters;

            return cipherParameters;
        }

        /// <summary>
        /// Wrap <paramref name="cp"/> in a <see cref="ParametersWithContext"/> envelope when <paramref name="context"/>
        /// is non-<c>null</c>; otherwise return <paramref name="cp"/> unchanged.
        /// </summary>
        public static ICipherParameters WithContext(ICipherParameters cp, byte[] context)
        {
            if (context != null)
            {
                cp = new ParametersWithContext(cp, context);
            }
            return cp;
        }

        /// <summary>
        /// Wrap <paramref name="cp"/> in a <see cref="ParametersWithRandom"/> envelope when <paramref name="random"/>
        /// is non-<c>null</c>; otherwise return <paramref name="cp"/> unchanged.
        /// </summary>
        public static ICipherParameters WithRandom(ICipherParameters cp, SecureRandom random)
        {
            if (random != null)
            {
                cp = new ParametersWithRandom(cp, random);
            }
            return cp;
        }

        /// <summary>
        /// Wrap <paramref name="cp"/> in a <see cref="ParametersWithUkm"/> envelope when <paramref name="ukm"/>
        /// is non-<c>null</c>; otherwise return <paramref name="cp"/> unchanged.
        /// </summary>
        public static ICipherParameters WithUkm(ICipherParameters cp, byte[] ukm)
        {
            if (ukm != null)
            {
                cp = new ParametersWithUkm(cp, ukm);
            }
            return cp;
        }

        private static Asn1OctetString CreateIVOctetString(SecureRandom random, int ivLength)
        {
            return new DerOctetString(CreateIV(random, ivLength));
        }

        private static byte[] CreateIV(SecureRandom random, int ivLength)
        {
            return SecureRandom.GetNextBytes(random, ivLength);
        }

        private static int FindBasicIVSize(string canonicalName)
        {
            return BasicIVSizes.TryGetValue(canonicalName, out int keySize) ? keySize : -1;
        }
    }
}
