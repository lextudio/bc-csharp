namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using Integers = Org.BouncyCastle.Utilities.Integers;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// Parameter specifier for the PGP string-to-key password based key derivation function.
/// There are different S2K modes:
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc4880.html#section-3.7"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-string-to-key-s2k-specifier"/>
/// <seealso href="https://www.ietf.org/archive/id/draft-koch-librepgp-01.html#name-string-to-key-s2k-specifier"/>
/// <remarks>
/// <list type="bullet">
///     <item><description>
///         In <see cref="S2k.Simple"/> mode, a single iteration of the hash algorithm is performed to derived a key
///         from the given passphrase.
///         This mode is deprecated and MUST NOT be generated.
///     </description></item>
///     <item><description>
///         The <see cref="S2k.Salted"/> mode is like <see cref="S2k.Simple"/>, but uses an additional salt value.
///         This mode is deprecated and MUST NOT be generated.
///     </description></item>
///     <item><description>
///         In <see cref="S2k.SaltedAndIterated"/> mode, S2K takes a single byte iteration count specifier, which is converted to an
///         actual iteration count using a formula that grows the iteration count exponentially as the byte
///         value increases.
///         e.g. <c>0x01</c> == 1088 iterations, and <c>0xFF</c> == 65,011,712 iterations.
///     </description></item>
///     <item><description>
///         The <see cref="S2k.SaltedAndIterated"/> mode uses both iteration and a salt value.
///         This mode is recommended for applications that want to stay backwards compatible.
///     </description></item>
///     <item><description>
///         The new <see cref="S2k.Argon2"/> mode does key derivation using salted Argon2, which is a memory-hard hash algorithm.
///         This mode is generally recommended over <see cref="S2k.SaltedAndIterated"/>.
///     </description></item>
/// </list>
/// </remarks>
public partial class S2k : BcpgObject {
	private const int EXPBIAS = 6;

	/// <summary>
	/// Simple key generation. A single non-salted iteration of a hash function.
	/// This method is deprecated to use, since it can be brute-forced when used
	/// with a low-entropy string, such as those typically provided by users.
	/// Additionally, the usage of Simple S2K can lead to key and IV reuse.
	/// Therefore, in OpenPGP v6, when generating an S2K specifier,
	/// an implementation MUST NOT use Simple S2K.
	/// </summary>
	/// <remarks>Deprecated. use <see cref="S2k.SaltedAndIterated"/> or <see cref="S2k.Argon2"/> instead.</remarks>
	public const int Simple = 0;

	/// <summary>
	/// Salted key generation. A single iteration of a hash function with a (unique) salt.
	/// This method is deprecated to use, since it can be brute-forced when used
	/// with a low-entropy string, such as those typically provided by users.
	/// Therefore, in OpenPGP v6, an implementation SHOULD NOT generate a Salted S2K,
	/// unless the implementation knows that the input string is high-entropy.
	/// </summary>
	/// <remarks>Deprecated. use <see cref="S2k.SaltedAndIterated"/> or <see cref="S2k.Argon2"/> instead.</remarks>
	public const int Salted = 1;

	/// <summary>
	/// Salted and iterated key generation. Multiple iterations of a hash function, with a salt.
	/// This method MAY be used if <see cref="S2k.Argon2"/> is not available.
	/// </summary>
	public const int SaltedAndIterated = 3;

	/// <summary>Memory-hard, salted key generation using Argon2 hash algorithm.</summary>
	/// <seealso cref="S2k.Argon2Params"/>
	public const int Argon2 = 4;

	/// <summary>GNU S2K extension.</summary>
	/// <seealso cref="S2k.GnuDummyParams"/>
	public const int GnuDummyS2k = 101;

	/// <summary>Do not store the secret part at all.</summary>
	/// <seealso cref="S2k.GnuDummyParams"/>
	public const int GnuProtectionModeNoPrivateKey = 1;

	/// <summary>A stub to access smartcards.</summary>
	/// <seealso cref="S2k.GnuDummyParams"/>
	public const int GnuProtectionModeDivertToCard = 2;

	/// <summary>The (GnuPG) internal representation of a private key.</summary>
	/// <seealso cref="S2k.GnuDummyParams"/>
	public const int GnuProtectionModeInternal = 3;

	internal int type;

	internal int algorithm;

	internal byte[] iv;

	internal int itCount = -1;

	internal int passes = -1;

	internal int protectionMode = -1;

	internal int parallelism;

	internal int memorySizeExponent;

	/// <summary>Parse an S2K specifier from an OpenPGP packet input stream.</summary>
	/// <param name="in">packet input stream</param>
	/// <exception cref="UnsupportedPacketVersionException">if an unsupported S2K type is encountered</exception>
	/// <remarks>Throws <c>IOException</c></remarks>
	internal S2k(InputStream @in) {
		DataInputStream dIn = new DataInputStream(@in);
		type = dIn.Read();
		switch (type) {
		case Simple:
			algorithm = dIn.Read();
			break;
		case Salted:
			algorithm = dIn.Read();
			iv = new byte[8];
			dIn.ReadFully(iv, 0, iv.Length);
			break;
		case SaltedAndIterated:
			algorithm = dIn.Read();
			iv = new byte[8];
			dIn.ReadFully(iv, 0, iv.Length);
			itCount = dIn.Read();
			break;
		case Argon2:
			iv = new byte[16];
			dIn.ReadFully(iv);
			passes = dIn.Read();
			parallelism = dIn.Read();
			memorySizeExponent = dIn.Read();
			break;
		case GnuDummyS2k:
			algorithm = dIn.Read();
			dIn.Read();
			// G
			dIn.Read();
			// N
			dIn.Read();
			// U
			protectionMode = dIn.Read();
			// protection mode
			break;
		default:
			throw new UnsupportedPacketVersionException("Invalid S2K type: " + type);
		}
	}

	/// <summary>Constructs a specifier for a <see cref="S2k.Simple">simple</see> S2K generation.</summary>
	/// <param name="algorithm">the <see cref="IHashAlgorithmTags">digest algorithm</see> to use.</param>
	public S2k(global::Org.BouncyCastle.Bcpg.HashAlgorithmTag algorithm) {
		int algorithm_ = ((int)algorithm);
		this.type = Simple;
		this.algorithm = algorithm_;
	}

	/// <summary>Constructs a specifier for a <see cref="S2k.Salted">salted</see> S2K generation.</summary>
	/// <param name="algorithm">the <see cref="IHashAlgorithmTags">digest algorithm</see> to use.</param>
	/// <param name="iv">the salt to apply to input to the key generation.</param>
	public S2k(global::Org.BouncyCastle.Bcpg.HashAlgorithmTag algorithm, byte[] iv) {
		int algorithm_ = ((int)algorithm);
		this.type = Salted;
		this.algorithm = algorithm_;
		this.iv = iv;
	}

	/// <summary>
	/// Constructs a specifier for a <see cref="S2k.SaltedAndIterated">salted and iterated</see> S2K generation.
	/// </summary>
	/// <param name="algorithm">the <see cref="IHashAlgorithmTags">digest algorithm</see> to iterate.</param>
	/// <param name="iv">the salt to apply to input to the key generation.</param>
	/// <param name="itCount">the single byte iteration count specifier.</param>
	public S2k(global::Org.BouncyCastle.Bcpg.HashAlgorithmTag algorithm, byte[] iv, int itCount) {
		int algorithm_ = ((int)algorithm);
		this.type = SaltedAndIterated;
		this.algorithm = algorithm_;
		this.iv = iv;
		if (itCount >= 256 && itCount <= 65536) {
			throw new System.ArgumentException("invalid itCount");
		}
		this.itCount = itCount;
	}

	/// <summary>Constructs a specifier for an <see cref="S2k.Argon2">S2K method using Argon2</see>.</summary>
	/// <param name="argon2Params">argon2 parameters</param>
	public S2k(S2k.Argon2Params argon2Params) {
		this.type = Argon2;
		this.iv = argon2Params.Salt;
		this.passes = argon2Params.Passes;
		this.parallelism = argon2Params.Parallelism;
		this.memorySizeExponent = argon2Params.MemSizeExp;
	}

	/// <summary>Construct a specifier for an S2K using the <see cref="S2k.GnuDummyS2k"/> method.</summary>
	/// <param name="gnuDummyParams">GNU_DUMMY_S2K parameters</param>
	public S2k(S2k.GnuDummyParams gnuDummyParams) {
		this.type = GnuDummyS2k;
		this.protectionMode = gnuDummyParams.ProtectionMode;
	}

	/// <summary>Return a new S2K instance using the <see cref="S2k.Simple"/> method, using the given hash</summary>
	/// <param name="algorithm">hash algorithm tag</param>
	/// <returns>S2K</returns>
	/// <remarks><code>algorithm</code>.</remarks>
	public static S2k SimpleS2K(int algorithm) {
		return new S2k((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(algorithm));
	}

	/// <summary>Return a new S2K instance using the <see cref="S2k.Salted"/> method, using the given hash</summary>
	/// <param name="algorithm">hash algorithm tag</param>
	/// <param name="salt">salt</param>
	/// <returns>S2K</returns>
	/// <remarks>
	/// <code>algorithm</code>
	/// and <code>salt</code>.
	/// </remarks>
	public static S2k SaltedS2K(int algorithm, byte[] salt) {
		return new S2k((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(algorithm), salt);
	}

	/// <summary>
	/// Return a new S2K instance using the <see cref="S2k.SaltedAndIterated"/> method, using the given hash
	/// </summary>
	/// <param name="algorithm">hash algorithm tag</param>
	/// <param name="salt">salt</param>
	/// <param name="iterationCount">number of iterations</param>
	/// <returns>S2K</returns>
	/// <remarks>
	/// <code>algorithm</code>,
	/// <code>salt</code> and <code>iterationCount</code>.
	/// </remarks>
	public static S2k SaltedAndIteratedS2K(int algorithm, byte[] salt, int iterationCount) {
		return new S2k((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(algorithm), salt, iterationCount);
	}

	/// <summary>Return a new S2K instance using the <see cref="S2k.Argon2"/> method, using the given argon2</summary>
	/// <param name="parameters">argon2 parameters</param>
	/// <returns>S2K</returns>
	/// <remarks><code>parameters</code>.</remarks>
	public static S2k Argon2S2k(S2k.Argon2Params parameters) {
		return new S2k(parameters);
	}

	/// <summary>
	/// Return a new S2K instance using the <see cref="S2k.GnuDummyS2k"/> method, using the given GNU Dummy S2K
	/// </summary>
	/// <param name="parameters">GNU Dummy S2K parameters</param>
	/// <returns>S2K</returns>
	/// <remarks><code>parameters</code>.</remarks>
	public static S2k GnuDummyS2K(S2k.GnuDummyParams parameters) {
		return new S2k(parameters);
	}

	/// <summary>Gets the S2K specifier type.</summary>
	/// <seealso cref="S2k.Simple"/>
	/// <seealso cref="S2k.Salted"/>
	/// <seealso cref="S2k.SaltedAndIterated"/>
	/// <seealso cref="S2k.Argon2"/>
	/// <returns>type</returns>
	public virtual int Type {
		get {
			return type;
		}
	}

	/// <summary>
	/// Gets the <see cref="IHashAlgorithmTags">hash algorithm</see> for this S2K.
	/// Only used for <see cref="S2k.Simple"/>, <see cref="S2k.Salted"/>, <see cref="S2k.SaltedAndIterated"/>
	/// </summary>
	/// <returns>hash algorithm</returns>
	public virtual global::Org.BouncyCastle.Bcpg.HashAlgorithmTag HashAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(algorithm);
		}
	}

	/// <summary>
	/// Gets the iv/salt to use for the key generation.
	/// The value of this field depends on the S2K <c>type</c>:
	/// </summary>
	/// <value>IV</value>
	/// <remarks>
	/// <list type="bullet">
	///     <item><description><see cref="S2k.Simple"/>: <code>null</code></description></item>
	///     <item><description><see cref="S2k.Salted"/>: 8 octets</description></item>
	///     <item><description><see cref="S2k.SaltedAndIterated"/>: 8 octets</description></item>
	///     <item><description><see cref="S2k.Argon2"/>: 16 octets</description></item>
	/// </list>
	/// </remarks>
	public virtual byte[] IV {
		get {
			return iv;
		}
	}

	/// <summary>
	/// Gets the actual (expanded) iteration count.
	/// Only used for <see cref="S2k.SaltedAndIterated"/>.
	/// </summary>
	/// <returns>iteration count</returns>
	public virtual long IterationCount {
		get {
			if (itCount >= 256) {
				return itCount;
			}
			return (16 + (itCount & 15)) << ((itCount >> 4) + EXPBIAS);
		}
	}

	/// <summary>Return the number of passes - only Argon2.</summary>
	/// <value>number of passes</value>
	public virtual int Passes {
		get {
			return passes;
		}
	}

	/// <summary>Gets the protection mode - only if GNU_DUMMY_S2K.</summary>
	/// <seealso cref="S2k.GnuProtectionModeNoPrivateKey"/>
	/// <seealso cref="S2k.GnuProtectionModeDivertToCard"/>
	/// <returns>GNU dummy-s2k protection mode</returns>
	public virtual int ProtectionMode {
		get {
			return protectionMode;
		}
	}

	/// <summary>Gets the degree of parallelism - only if ARGON_2.</summary>
	/// <value>parallelism</value>
	public virtual int Parallelism {
		get {
			return parallelism;
		}
	}

	/// <summary>Gets the memory size exponent - only if ARGON_2.</summary>
	/// <value>memory size exponent</value>
	public virtual int MemorySizeExponent {
		get {
			return memorySizeExponent;
		}
	}

	/// <summary>Encode the packet into the given <see cref="BcpgOutputStream"/>.</summary>
	/// <param name="out">packet output stream</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public override void Encode(BcpgOutputStream @out) {
		@out.Write(type);
		switch (type) {
		case Simple:
			@out.Write(algorithm);
			break;
		case Salted:
			@out.Write(algorithm);
			@out.Write(iv);
			break;
		case SaltedAndIterated:
			@out.Write(algorithm);
			@out.Write(iv);
			WriteOneOctetOrThrow(@out, itCount, "Iteration count");
			break;
		case Argon2:
			@out.Write(iv);
			WriteOneOctetOrThrow(@out, passes, "Passes");
			WriteOneOctetOrThrow(@out, parallelism, "Parallelism");
			WriteOneOctetOrThrow(@out, memorySizeExponent, "Memory size exponent");
			break;
		case GnuDummyS2k:
			@out.Write(algorithm);
			@out.Write('G');
			@out.Write('N');
			@out.Write('U');
			@out.Write(protectionMode);
			break;
		default:
			throw new System.InvalidOperationException("Unknown S2K type " + type);
		}
	}

	/// <summary>
	/// Throw an <c>IllegalArgumentException</c> if the value cannot be encoded,
	/// otherwise write the value to the output stream.
	/// </summary>
	/// <param name="out">output stream</param>
	/// <param name="val">value</param>
	/// <param name="valName">name of the value for the error message</param>
	/// <remarks>
	/// <para>Throws <c>IllegalArgumentException</c> if the value cannot be encoded</para><para>Throws <c>IOException</c> potentially thrown by <see cref="BcpgOutputStream.Write"/></para>
	/// </remarks>
	private void WriteOneOctetOrThrow(BcpgOutputStream @out, int val, string valName) {
		if ((val & unchecked((int)0xFFFFFF00)) != 0) {
			throw new System.InvalidOperationException(valName + " not encodable");
		}
		@out.Write(val);
	}

	/// <summary>Parameters for Argon2 S2K.</summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-argon2"/>
	public partial class Argon2Params {
		internal readonly byte[] salt;

		internal readonly int passes;

		internal readonly int parallelism;

		internal readonly int memSizeExp;

		/// <summary>
		/// Uniformly safe and recommended parameters not tailored to any hardware.
		/// Uses Argon2id, 1 pass, 4 parallelism, 2 GiB RAM.
		/// </summary>
		/// <seealso href="https://www.rfc-editor.org/rfc/rfc9106.html#section-4-6.1"/>
		public Argon2Params() : this(CryptoServicesRegistrar.SecureRandom) {
		}

		/// <summary>
		/// Uniformly safe and recommended parameters not tailored to any hardware.
		/// Uses Argon2id, 1 pass, 4 parallelism, 2 GiB RAM.
		/// </summary>
		/// <seealso href="https://www.rfc-editor.org/rfc/rfc9106.html#section-4-6.1"/>
		public Argon2Params(SecureRandom secureRandom) : this(1, 4, 21, secureRandom) {
		}

		/// <summary>Create customized Argon2 S2K parameters.</summary>
		/// <param name="passes">number of iterations, must be greater than 0</param>
		/// <param name="parallelism">number of lanes, must be greater 0</param>
		/// <param name="memSizeExp">exponent for memory consumption, must be between <code>3 + ⌈log₂p⌉</code> and <code>31</code></param>
		/// <param name="secureRandom">secure random generator to initialize the salt vector</param>
		public Argon2Params(int passes, int parallelism, int memSizeExp, SecureRandom secureRandom) : this(MineSalt(secureRandom), passes, parallelism, memSizeExp) {
		}

		/// <summary>Create customized Argon2 S2K parameters.</summary>
		/// <param name="salt">16 bytes of random salt</param>
		/// <param name="passes">number of iterations, must be greater than 0</param>
		/// <param name="parallelism">number of lanes, must be greater 0</param>
		/// <param name="memSizeExp">exponent for memory consumption, must be between <code>3 + ⌈log₂p⌉</code> and <code>31</code></param>
		public Argon2Params(byte[] salt, int passes, int parallelism, int memSizeExp) {
			if (salt.Length != 16) {
				throw new System.ArgumentException("Argon2 uses 16 bytes of salt");
			}
			if (passes < 1 | passes > 255) {
				throw new System.ArgumentException("Passes MUST be an integer value from 1 to 255.");
			}
			if (parallelism < 1 || parallelism > 255) {
				throw new System.ArgumentException("Parallelism MUST be an integer value from 1 to 255.");
			}
			/*
			 * Memory size (i.e. 1 << memorySizeExponent) MUST be an integer number of kibibytes from 8*p to 2^32-1.
			 * Max here is 30 because we are treating memory size as a signed 32-bit value.
			 */
			int minExp = 3 + Integers.BitLength(parallelism - 1);
			int maxExp = 30;
			if (memSizeExp < minExp || memSizeExp > maxExp) {
				throw new System.ArgumentException("Memory size exponent MUST be an integer value from 3 + bitlen(parallelism - 1) to 30.");
			}
			this.salt = salt;
			this.passes = passes;
			this.parallelism = parallelism;
			this.memSizeExp = memSizeExp;
		}

		/// <summary>
		/// Uniformly safe and recommended parameters not tailored to any hardware.
		/// Uses Argon2id, 1 pass, 4 parallelism, 2 GiB RAM.
		/// </summary>
		/// <seealso href="https://www.rfc-editor.org/rfc/rfc9106.html#section-4-6.1"/>
		public static S2k.Argon2Params UniversallyRecommendedParameters() {
			return new S2k.Argon2Params(1, 4, 21, CryptoServicesRegistrar.SecureRandom);
		}

		/// <summary>
		/// Recommended parameters for memory constrained environments (64MiB RAM).
		/// Uses Argon2id with 3 passes, 4 lanes and 64 MiB RAM.
		/// </summary>
		/// <returns>safe parameters for memory constrained environments</returns>
		/// <seealso href="https://www.rfc-editor.org/rfc/rfc9106.html#section-4-6.2"/>
		public static S2k.Argon2Params MemoryConstrainedParameters() {
			return new S2k.Argon2Params(3, 4, 16, CryptoServicesRegistrar.SecureRandom);
		}

		/// <summary>Generate 16 bytes of random salt.</summary>
		/// <param name="secureRandom">random number generator instance</param>
		/// <returns>salt</returns>
		internal static byte[] MineSalt(SecureRandom secureRandom) {
			byte[] salt = new byte[16];
			secureRandom.NextBytes(salt);
			return salt;
		}

		/// <summary>Return a 16-byte byte array containing the salt</summary>
		/// <value>salt</value>
		/// <remarks><code>S</code>.</remarks>
		public virtual byte[] Salt {
			get {
				return salt;
			}
		}

		/// <summary>Return the number of passes</summary>
		/// <returns>number of passes</returns>
		/// <remarks><code>t</code>.</remarks>
		public virtual int Passes {
			get {
				return passes;
			}
		}

		/// <summary>Return the factor of parallelism</summary>
		/// <returns>parallelism</returns>
		/// <remarks><code>p</code>.</remarks>
		public virtual int Parallelism {
			get {
				return parallelism;
			}
		}

		/// <summary>Return the exponent indicating the memory size</summary>
		/// <value>memory size exponent</value>
		/// <remarks><code>m</code>.</remarks>
		public virtual int MemSizeExp {
			get {
				return memSizeExp;
			}
		}
	}

	/// <summary>Parameters for the <see cref="S2k.GnuDummyS2k"/> method.</summary>
	/// <seealso href="https://github.com/gpg/gnupg/blob/master/doc/DETAILS#gnu-extensions-to-the-s2k-algorithm"/>
	public partial class GnuDummyParams {
		internal readonly int protectionMode;

		internal GnuDummyParams(int protectionMode) {
			this.protectionMode = protectionMode;
		}

		/// <summary>Factory method for a GNU Dummy S2K indicating a missing private key.</summary>
		/// <returns>params</returns>
		public static S2k.GnuDummyParams NoPrivateKey() {
			return new S2k.GnuDummyParams(GnuProtectionModeNoPrivateKey);
		}

		/// <summary>Factory method for a GNU Dummy S2K indicating a private key located on a smart card.</summary>
		/// <returns>params</returns>
		public static S2k.GnuDummyParams DivertToCard() {
			return new S2k.GnuDummyParams(GnuProtectionModeDivertToCard);
		}

		/// <summary>Factory method for a GNU Dummy S2K indicating an internal private key.</summary>
		/// <returns>params</returns>
		public static S2k.GnuDummyParams Internal() {
			return new S2k.GnuDummyParams(GnuProtectionModeInternal);
		}

		/// <summary>Return the GNU Dummy S2K protection method.</summary>
		/// <value>protection method</value>
		public virtual int ProtectionMode {
			get {
				return protectionMode;
			}
		}
	}
}
