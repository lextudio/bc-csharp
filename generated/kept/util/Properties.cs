using System;
using System.Collections.Generic;
using System.Threading;

namespace Org.BouncyCastle.Utilities
{
    partial class Properties
    {
        /// <summary>
        /// Allow Argon2 parameters with a memory size below the minimum of 8 * parallelism KiB that RFC 9106 sec. 3.1
        /// requires.
        /// </summary>
        /// <remarks>
        /// bc-csharp versions prior to 2.8.0 accepted such parameters, padding the memory actually used up to the
        /// minimum but hashing in the requested size, so their output matches no RFC 9106 implementation. Since a
        /// password record cannot be upgraded without the password, hashes computed that way can only be verified with
        /// this property set to 'true'. It applies only to cost parameters from a trusted source (see the 'trusted'
        /// parameter of the Argon2Parameters.Builder constructor). Defaults to 'false'.
        /// </remarks>
        public static readonly string Argon2AllowLegacyMemory = "Org.BouncyCastle.Argon2.AllowLegacyMemory";

        /// <summary>
        /// The maximum permitted memory exponent (i.e. <c>memory &lt;= (1 &lt;&lt; MaxMemoryExp)</c>.
        /// </summary>
        /// <remarks>
        /// Defaults to 24 (16 GiB); the property may be raised up to a ceiling of 30, and a larger value is treated
        /// as 30. A value below 3 is a configuration error.
        /// </remarks>
        public static readonly string Argon2MaxMemoryExp = "Org.BouncyCastle.Argon2.MaxMemoryExp";

        /// <summary>
        /// The maximum number of Argon2 passes (iterations) accepted when a key is derived from untrusted cost
        /// parameters.
        /// </summary>
        /// <remarks>
        /// Defaults to 10. A value below 1 is a configuration error.
        /// </remarks>
        public static readonly string Argon2MaxPasses = "Org.BouncyCastle.Argon2.MaxPasses";

        /// <summary>
        /// The maximum Argon2 parallelism (lanes) accepted when a key is derived from untrusted cost parameters.
        /// </summary>
        /// <remarks>
        /// Defaults to 16; the property may be raised up to a ceiling of <c>(1 &lt;&lt; 24) - 1</c>, and a larger
        /// value is treated as that ceiling. A value below 1 is a configuration error.
        /// </remarks>
        public static readonly string Argon2MaxParallelism = "Org.BouncyCastle.Argon2.MaxParallelism";

        /// <summary>
        /// Allow unsafe INTEGER encodings (such as redundant leading bytes) to be accepted when parsing ASN.1.
        /// </summary>
        public static readonly string Asn1AllowUnsafeInteger = "Org.BouncyCastle.Asn1.AllowUnsafeInteger";

        /// <summary>The maximum nesting depth accepted when parsing ASN.1.</summary>
        public static readonly string Asn1MaxDepth = "Org.BouncyCastle.Asn1.MaxDepth";

        /// <summary>
        /// Allow legacy RSA PKCS#1 v1.5 key-transport unwrap in CMS when the content-encryption key has no fixed size.
        /// </summary>
        /// <remarks>
        /// Without a fixed key size to target, the standard constant-time defense against the Bleichenbacher padding
        /// Oracle cannot be applied. Setting this property to 'true' allows the unwrap to proceed anyway, which is not
        /// recommended, since it leaves the padding oracle intact.
        /// </remarks>
        public static readonly string CmsAllowLenientRsaPkcs1 = "Org.BouncyCastle.Cms.AllowLenientRsaPkcs1";

        /// <summary>The maximum field size, in bits, of binary-field elliptic curves that will be accepted.</summary>
        public static readonly string ECF2mMaxSize = "Org.BouncyCastle.EC.F2m_MaxSize";

        /// <summary>The maximum field size, in bits, of prime-field elliptic curves that will be accepted.</summary>
        public static readonly string ECFpMaxSize = "Org.BouncyCastle.EC.Fp_MaxSize";

        /// <summary>
        /// The primality certainty used when validating the field prime of prime-field elliptic curves.
        /// </summary>
        public static readonly string ECFpCertainty = "Org.BouncyCastle.EC.Fp_Certainty";

        /// <summary>Disable all format-preserving encryption (FPE) algorithms when set to true.</summary>
        public static readonly string FpeDisable = "Org.BouncyCastle.Fpe.Disable";

        /// <summary>Disable the FPE FF1 algorithm when set to true.</summary>
        public static readonly string FpeDisableFf1 = "Org.BouncyCastle.Fpe.Disable_Ff1";

        /// <summary>
        /// Allow GOST key AlgorithmIdentifier parameters that do not match the structure required for the key
        /// algorithm, where earlier bc-csharp versions could write them.
        /// </summary>
        /// <remarks>
        /// bc-csharp versions prior to 2.8.0 could encode a GOST R 34.10-2012 key with an encryptionParamSet, which
        /// the RFC 9215 parameters structure does not have, a key on a TC26 parameter set under the GOST R 34.10-2001
        /// key algorithm, which RFC 4491 does not allow, or a key whose parameters identify a different key
        /// algorithm (e.g. a GOST R 34.11-94 digestParamSet under a GOST R 34.10-2012 key algorithm). This property
        /// defaults to 'false'; set it to 'true' to accept such keys.
        /// </remarks>
        public static readonly string GostAllowLenientKeyParameters = "Org.BouncyCastle.Gost.AllowLenientKeyParameters";

        /// <summary>
        /// Lower bound, in bytes, on the PBKDF2 key length (explicit, or the encryption scheme's default) honoured when
        /// decrypting with PBES2. Default 5.
        /// </summary>
        /// <remarks>
        /// PBKDF2 output for a shorter key length is a prefix of that for a longer one, and the keyLength (like the
        /// encryption scheme) is not authenticated. Given an oracle on whether a crafted file decrypts, short key
        /// lengths let an attacker recover the derived key of another file sharing its KDF parameters, a few bytes at
        /// a time (RFC 8018 section 4.1). The default admits OpenSSL's 40-bit RC2; raise it to harden further, or
        /// lower it to read legacy files with shorter keys.
        /// </remarks>
        public static readonly string PbeMinKeyLength = "Org.BouncyCastle.Pbe.MinKeyLength";

        /// <summary>
        /// When set to <c>true</c>, suppresses the error raised when loading a PKCS12 store with a password, for data
        /// that does not require a password.
        /// </summary>
        public static readonly string Pkcs12IgnoreUselessPassword = "Org.BouncyCastle.Pkcs12.IgnoreUselessPassword";

        /// <summary>
        /// If set, a PKCS12 file with a larger iteration count on PBE processing will be rejected. Default 5,000,000.
        /// </summary>
        public static readonly string Pkcs12MaxIterationCount = "Org.BouncyCastle.Pkcs12.MaxIterationCount";

        /// <summary>
        /// The PBE iteration count the PKCS12 keystore uses when <b>writing</b> a file - the write-side counterpart of
        /// <see cref="Pkcs12MaxIterationCount"/>, which only bounds what is accepted on load. Default 300,000 for the
        /// key and certificate encryption, twice that for the integrity MAC.
        /// </summary>
        /// <remarks>
        /// Note that Windows currently reports an error importing a PKCS#12 file whose key and certificate encryption
        /// uses a PBE iteration count of 600,000 or greater (it accepts 600,000 for the MAC), so setting this property
        /// to 600,000 or more produces files Windows may refuse.
        /// <para>
        /// A value outside 1..2,500,000 is ignored and the default used, so a mistyped property fails towards the
        /// default rather than towards a file with no PBE work in it; the upper bound keeps the doubled MAC count
        /// inside the 5,000,000 that <see cref="Pkcs12MaxIterationCount"/> defaults to, so a file written under this
        /// property can always be read back.
        /// </para>
        /// </remarks>
        public static readonly string Pkcs12StoreIterationCount = "Org.BouncyCastle.Pkcs12.StoreIterationCount";

        /// <summary>Relax the strict checking of PKCS#1 encodings when set to true.</summary>
        public static readonly string Pkcs1NotStrict = "Org.BouncyCastle.Pkcs1.NotStrict";

        /// <summary>Allow RSA moduli that fail the usual safety checks when set to true.</summary>
        public static readonly string RsaAllowUnsafeModulus = "Org.BouncyCastle.Rsa.AllowUnsafeModulus";

        /// <summary>The maximum number of Miller-Rabin tests performed when validating RSA moduli.</summary>
        public static readonly string RsaMaxMRTests = "Org.BouncyCastle.Rsa.MaxMRTests";

        /// <summary>The maximum size, in bits, of RSA moduli that will be accepted.</summary>
        public static readonly string RsaMaxSize = "Org.BouncyCastle.Rsa.MaxSize";

        /// <summary>Allow X.509 certificates whose TBSCertificate is not DER encoded when set to true.</summary>
        public static readonly string X509AllowNonDerTbsCertificate = "Org.BouncyCastle.X509.Allow_Non-DER_TBSCert";

        /// <summary>
        /// Salvage a non-contiguous iPAddress name-constraint subnet mask instead of rejecting it. An iPAddress
        /// name constraint carries a subnet mask expected to be CIDR (a run of leading 1-bits); a non-contiguous
        /// mask is malformed per RFC 4632 and also lets the subtree set-algebra mint new ranges (a super-linear
        /// blow-up on hostile input). By default such a constraint is rejected (fail-closed). When set, the mask
        /// is instead rounded to the most-restrictive contiguous mask for its context - a permitted subtree is
        /// narrowed (fill up to the last 1-bit; under-permit), an excluded subtree is broadened (keep only the
        /// leading 1-bits; over-exclude) - so validation can only get stricter, never laxer. Strict rejection is
        /// the default; this is a safety valve, not a recommended mode.
        /// </summary>
        public static readonly string X509AllowLenientIPAddressMask =
            "Org.BouncyCastle.X509.AllowLenientIPAddressMask";

        private static readonly ThreadLocal<Dictionary<string, string>> ThreadProperties =
            new ThreadLocal<Dictionary<string, string>>();

        /// <summary>Clear the thread-specific properties of the calling thread, discarding the whole table.</summary>
        public static void Clear() => ThreadProperties.Value = null;

        /// <summary>Remove all entries from the thread-specific properties of the calling thread.</summary>
        public static void ClearThreadProperties() => ThreadProperties.Value?.Clear();

        /// <summary>
        /// Get a boolean property, falling back to a default if it is not defined or cannot be parsed.
        /// </summary>
        /// <param name="propertyName">The name of the property.</param>
        /// <param name="defaultValue">
        /// The value to return if the property is not defined or is not a valid boolean.
        /// </param>
        /// <returns>The property value, or <paramref name="defaultValue"/>.</returns>
        public static bool GetBoolean(string propertyName, bool defaultValue) =>
            TryGetBoolean(propertyName, out bool propertyValue) ? propertyValue : defaultValue;

        /// <summary>
        /// Get a 32-bit integer property, falling back to a default if it is not defined or cannot be parsed.
        /// </summary>
        /// <param name="propertyName">The name of the property.</param>
        /// <param name="defaultValue">
        /// The value to return if the property is not defined or is not a valid integer.
        /// </param>
        /// <returns>The property value, or <paramref name="defaultValue"/>.</returns>
        public static int GetInt32(string propertyName, int defaultValue) =>
            TryGetInt32(propertyName, out int propertyValue) ? propertyValue : defaultValue;

        /// <summary>
        /// Get a 64-bit integer property, falling back to a default if it is not defined or cannot be parsed.
        /// </summary>
        /// <param name="propertyName">The name of the property.</param>
        /// <param name="defaultValue">
        /// The value to return if the property is not defined or is not a valid integer.
        /// </param>
        /// <returns>The property value, or <paramref name="defaultValue"/>.</returns>
        public static long GetInt64(string propertyName, long defaultValue) =>
            TryGetInt64(propertyName, out long propertyValue) ? propertyValue : defaultValue;

        /// <summary>
        /// Return the <c>string</c> value of the property <paramref name="name"/>.
        /// </summary>
        /// <remarks>
        /// Property evaluation order is thread properties first, then environment variables.
        /// </remarks>
        /// <param name="name">The name of the property.</param>
        /// <returns>
        /// The <c>string</c> value of the <paramref name="name"/> property, or <c>null</c> if not defined.
        /// </returns>
        public static string GetProperty(string name) =>
            GetThreadProperty(name) ?? Platform.GetEnvironmentVariable(name);

        /// <summary>
        /// Return the <c>string</c> value of the property <paramref name="name"/>, or
        /// <paramref name="defaultValue"/> if that property is not defined.
        /// </summary>
        /// <remarks>
        /// Property evaluation order is thread properties first, then environment variables.
        /// </remarks>
        /// <param name="name">The name of the property.</param>
        /// <param name="defaultValue">The default value to return in case the property is not defined.</param>
        /// <returns>
        /// The <c>string</c> value of the <paramref name="name"/> property, or <paramref name="defaultValue"/>
        /// if not defined.
        /// </returns>
        public static string GetProperty(string name, string defaultValue) => GetProperty(name) ?? defaultValue;

        /// <summary>Get the value of a thread-specific property.</summary>
        /// <param name="name">The name of the property.</param>
        /// <returns>The value, or null if the calling thread has not set the property.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="name"/> is null.</exception>
        public static string GetThreadProperty(string name)
        {
            if (name == null)
                throw new ArgumentNullException(nameof(name));

            var threadProperties = ThreadProperties.Value;
            if (threadProperties != null && threadProperties.TryGetValue(name, out var value))
                return value;

            return null;
        }

        /// <summary>Remove a thread-specific property.</summary>
        /// <param name="name">The name of the property.</param>
        /// <returns>true if the property was present and was removed, false otherwise.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="name"/> is null.</exception>
        public static bool RemoveThreadProperty(string name)
        {
            if (name == null)
                throw new ArgumentNullException(nameof(name));

            var threadProperties = ThreadProperties.Value;
            if (threadProperties != null)
                return threadProperties.Remove(name);

            return false;
        }

        /// <summary>Set a thread-specific property to a boolean value.</summary>
        /// <param name="propertyName">The name of the property.</param>
        /// <param name="propertyValue">The value to set.</param>
        public static void SetThreadBoolean(string propertyName, bool propertyValue) =>
            SetThreadProperty(propertyName, propertyValue.ToString());

        /// <summary>Set a thread-specific property to a 32-bit integer value.</summary>
        /// <param name="propertyName">The name of the property.</param>
        /// <param name="propertyValue">The value to set.</param>
        public static void SetThreadInt32(string propertyName, int propertyValue) =>
            SetThreadProperty(propertyName, propertyValue.ToString());

        /// <summary>Set a thread-specific property to a 64-bit integer value.</summary>
        /// <param name="propertyName">The name of the property.</param>
        /// <param name="propertyValue">The value to set.</param>
        public static void SetThreadInt64(string propertyName, long propertyValue) =>
            SetThreadProperty(propertyName, propertyValue.ToString());

        /// <summary>Set a thread-specific property to a string value.</summary>
        /// <param name="name">The name of the property.</param>
        /// <param name="value">The value to set.</param>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="name"/> or <paramref name="value"/> is null.
        /// </exception>
        public static void SetThreadProperty(string name, string value)
        {
            if (name == null)
                throw new ArgumentNullException(nameof(name));
            if (value == null)
                throw new ArgumentNullException(nameof(value));

            var threadProperties = ThreadProperties.Value ?? InitThreadProperties();

            threadProperties[name] = value;
        }

        /// <summary>Try to get a boolean property.</summary>
        /// <param name="propertyName">The name of the property.</param>
        /// <param name="propertyValue">On success, the value of the property.</param>
        /// <returns>true if the property is defined and is a valid boolean, false otherwise.</returns>
        public static bool TryGetBoolean(string propertyName, out bool propertyValue) =>
            bool.TryParse(GetProperty(propertyName), out propertyValue);

        /// <summary>Try to get a 32-bit integer property.</summary>
        /// <param name="propertyName">The name of the property.</param>
        /// <param name="propertyValue">On success, the value of the property.</param>
        /// <returns>true if the property is defined and is a valid integer, false otherwise.</returns>
        public static bool TryGetInt32(string propertyName, out int propertyValue) =>
            int.TryParse(GetProperty(propertyName), out propertyValue);

        /// <summary>Try to get a 64-bit integer property.</summary>
        /// <param name="propertyName">The name of the property.</param>
        /// <param name="propertyValue">On success, the value of the property.</param>
        /// <returns>true if the property is defined and is a valid integer, false otherwise.</returns>
        public static bool TryGetInt64(string propertyName, out long propertyValue) =>
            long.TryParse(GetProperty(propertyName), out propertyValue);

        /// <summary>
        /// Run an action or function with a thread-specific property temporarily set, restoring the previous state
        /// afterwards.
        /// </summary>
        /// <param name="name">The name of the property.</param>
        /// <param name="value">The value to set while running.</param>
        /// <param name="action">The action to run.</param>
        public static void WithThreadProperty(string name, string value, Action action) =>
            WithThreadProperty<object, object>(name, value, arg: null, (object ignore) => { action(); return null; });

        /// <summary>
        /// Run an action or function with a thread-specific property temporarily set, restoring the previous state
        /// afterwards.
        /// </summary>
        /// <param name="name">The name of the property.</param>
        /// <param name="value">The value to set while running.</param>
        /// <param name="func">The function to run.</param>
        public static TResult WithThreadProperty<TResult>(string name, string value, Func<TResult> func) =>
            WithThreadProperty<object, TResult>(name, value, arg: null, (object ignore) => func());

        /// <summary>
        /// Run an action or function with a thread-specific property temporarily set, restoring the previous state
        /// afterwards.
        /// </summary>
        /// <param name="name">The name of the property.</param>
        /// <param name="value">The value to set while running.</param>
        /// <param name="arg">The argument to pass to <paramref name="func"/>.</param>
        /// <param name="func">The function to run.</param>
        public static TResult WithThreadProperty<TArg, TResult>(string name, string value, TArg arg,
            Func<TArg, TResult> func)
        {
            if (name == null)
                throw new ArgumentNullException(nameof(name));
            if (value == null)
                throw new ArgumentNullException(nameof(value));
            if (func == null)
                throw new ArgumentNullException(nameof(func));

            string previousValue = GetThreadProperty(name);

            SetThreadProperty(name, value);

            try
            {
                return func.Invoke(arg);
            }
            finally
            {
                if (previousValue == null)
                {
                    RemoveThreadProperty(name);
                }
                else
                {
                    SetThreadProperty(name, previousValue);
                }
            }
        }

        private static Dictionary<string, string> InitThreadProperties()
        {
            var threadProperties = new Dictionary<string, string>();
            ThreadProperties.Value = threadProperties;
            return threadProperties;
        }
    }
}
