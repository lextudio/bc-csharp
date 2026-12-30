namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using Integers = Org.BouncyCastle.Utilities.Integers;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * Parameter specifier for the PGP string-to-key password based key derivation function.
 * There are different S2K modes:
 * <ul>
 *     <li>
 *         In {@link #SIMPLE} mode, a single iteration of the hash algorithm is performed to derived a key
 *         from the given passphrase.
 *         This mode is deprecated and MUST NOT be generated.
 *     </li>
 *     <li>
 *         The {@link #SALTED} mode is like {@link #SIMPLE}, but uses an additional salt value.
 *         This mode is deprecated and MUST NOT be generated.
 *     </li>
 *     <li>
 *         In {@link #SALTED_AND_ITERATED} mode, S2K takes a single byte iteration count specifier, which is converted to an
 *         actual iteration count using a formula that grows the iteration count exponentially as the byte
 *         value increases.
 *         e.g. <code>0x01</code> == 1088 iterations, and <code>0xFF</code> == 65,011,712 iterations.
 *     </li>
 *     <li>
 *         The {@link #SALTED_AND_ITERATED} mode uses both iteration and a salt value.
 *         This mode is recommended for applications that want to stay backwards compatible.
 *     </li>
 *     <li>
 *         The new {@link #ARGON_2} mode does key derivation using salted Argon2, which is a memory-hard hash algorithm.
 *         This mode is generally recommended over {@link #SALTED_AND_ITERATED}.
 *     </li>
 * </ul>
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc4880.html#section-3.7">
 *     RFC4880 - String-to-Key (S2K) Specifiers</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-string-to-key-s2k-specifier">
 *     RFC9580 - String-to-Key (S2K) Specifier</a>
 * @see <a href="https://www.ietf.org/archive/id/draft-koch-librepgp-01.html#name-string-to-key-s2k-specifier">
 *     LibrePGP - String-to-Key (S2K) Specifiers</a>
 */
public partial class S2k : BcpgObject {
	private const int EXPBIAS = 6;

	/*
	 * Simple key generation. A single non-salted iteration of a hash function.
	 * This method is deprecated to use, since it can be brute-forced when used
	 * with a low-entropy string, such as those typically provided by users.
	 * Additionally, the usage of Simple S2K can lead to key and IV reuse.
	 * Therefore, in OpenPGP v6, when generating an S2K specifier,
	 * an implementation MUST NOT use Simple S2K.
	 *
	 * @deprecated use {@link #SALTED_AND_ITERATED} or {@link #ARGON_2} instead.
	 */
	public const int Simple = 0;

	/*
	 * Salted key generation. A single iteration of a hash function with a (unique) salt.
	 * This method is deprecated to use, since it can be brute-forced when used
	 * with a low-entropy string, such as those typically provided by users.
	 * Therefore, in OpenPGP v6, an implementation SHOULD NOT generate a Salted S2K,
	 * unless the implementation knows that the input string is high-entropy.
	 *
	 * @deprecated use {@link #SALTED_AND_ITERATED} or {@link #ARGON_2} instead.
	 */
	public const int Salted = 1;

	/*
	 * Salted and iterated key generation. Multiple iterations of a hash function, with a salt.
	 * This method MAY be used if {@link #ARGON_2} is not available.
	 */
	public const int SaltedAndIterated = 3;

	/*
	 * Memory-hard, salted key generation using Argon2 hash algorithm.
	 * @see Argon2Params
	 */
	public const int Argon2 = 4;

	/*
	 * GNU S2K extension.
	 * @see GNUDummyParams
	 */
	public const int GNU_DUMMY_S2K = 101;

	/*
	 * Do not store the secret part at all.
	 * @see GNUDummyParams
	 */
	public const int GnuProtectionModeNoPrivateKey = 1;

	/*
	 * A stub to access smartcards.
	 * @see GNUDummyParams
	 */
	public const int GnuProtectionModeDivertToCard = 2;

	/*
	 * The (GnuPG) internal representation of a private key.
	 * @see GNUDummyParams
	 */
	public const int GnuProtectionModeInternal = 3;

	internal int type;

	internal int algorithm;

	internal byte[] iv;

	internal int itCount = -1;

	internal int passes = -1;

	internal int protectionMode = -1;

	internal int parallelism;

	internal int memorySizeExponent;

	/*
	 * Parse an S2K specifier from an OpenPGP packet input stream.
	 * @param in packet input stream
	 * @throws IOException
	 * @throws UnsupportedPacketVersionException if an unsupported S2K type is encountered
	 */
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
		case GNU_DUMMY_S2K:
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

	/*
	 * Constructs a specifier for a {@link #SIMPLE simple} S2K generation.
	 *
	 * @param algorithm the {@link HashAlgorithmTags digest algorithm} to use.
	 */
	public S2k(global::Org.BouncyCastle.Bcpg.HashAlgorithmTag algorithm) {
		int algorithm_ = ((int)algorithm);
		this.type = Simple;
		this.algorithm = algorithm_;
	}

	/*
	 * Constructs a specifier for a {@link #SALTED salted} S2K generation.
	 *
	 * @param algorithm the {@link HashAlgorithmTags digest algorithm} to use.
	 * @param iv        the salt to apply to input to the key generation.
	 */
	public S2k(global::Org.BouncyCastle.Bcpg.HashAlgorithmTag algorithm, byte[] iv) {
		int algorithm_ = ((int)algorithm);
		this.type = Salted;
		this.algorithm = algorithm_;
		this.iv = iv;
	}

	/*
	 * Constructs a specifier for a {@link #SALTED_AND_ITERATED salted and iterated} S2K generation.
	 *
	 * @param algorithm the {@link HashAlgorithmTags digest algorithm} to iterate.
	 * @param iv        the salt to apply to input to the key generation.
	 * @param itCount   the single byte iteration count specifier.
	 */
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

	/*
	 * Constructs a specifier for an {@link #ARGON_2 S2K method using Argon2}.
	 *
	 * @param argon2Params argon2 parameters
	 */
	public S2k(S2k.Argon2Params argon2Params) {
		this.type = Argon2;
		this.iv = argon2Params.GetSalt();
		this.passes = argon2Params.Passes;
		this.parallelism = argon2Params.Parallelism;
		this.memorySizeExponent = argon2Params.GetMemSizeExp();
	}

	/*
	 * Construct a specifier for an S2K using the {@link #GNU_DUMMY_S2K} method.
	 *
	 * @param gnuDummyParams GNU_DUMMY_S2K parameters
	 */
	public S2k(S2k.GnuDummyParams gnuDummyParams) {
		this.type = GNU_DUMMY_S2K;
		this.protectionMode = gnuDummyParams.GetProtectionMode();
	}

	/*
	 * Return a new S2K instance using the {@link #SIMPLE} method, using the given hash <pre>algorithm</pre>.
	 *
	 * @param algorithm hash algorithm tag
	 * @return S2K
	 */
	public static S2k SimpleS2K(int algorithm) {
		return new S2k((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(algorithm));
	}

	/*
	 * Return a new S2K instance using the {@link #SALTED} method, using the given hash <pre>algorithm</pre>
	 * and <pre>salt</pre>.
	 *
	 * @param algorithm hash algorithm tag
	 * @param salt      salt
	 * @return S2K
	 */
	public static S2k SaltedS2K(int algorithm, byte[] salt) {
		return new S2k((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(algorithm), salt);
	}

	/*
	 * Return a new S2K instance using the {@link #SALTED_AND_ITERATED} method, using the given hash <pre>algorithm</pre>,
	 * <pre>salt</pre> and <pre>iterationCount</pre>.
	 *
	 * @param algorithm      hash algorithm tag
	 * @param salt           salt
	 * @param iterationCount number of iterations
	 * @return S2K
	 */
	public static S2k SaltedAndIteratedS2K(int algorithm, byte[] salt, int iterationCount) {
		return new S2k((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(algorithm), salt, iterationCount);
	}

	/*
	 * Return a new S2K instance using the {@link #ARGON_2} method, using the given argon2 <pre>parameters</pre>.
	 *
	 * @param parameters argon2 parameters
	 * @return S2K
	 */
	public static S2k Argon2S2k(S2k.Argon2Params parameters) {
		return new S2k(parameters);
	}

	/*
	 * Return a new S2K instance using the {@link #GNU_DUMMY_S2K} method, using the given GNU Dummy S2K <pre>parameters</pre>.
	 *
	 * @param parameters GNU Dummy S2K parameters
	 * @return S2K
	 */
	public static S2k GnuDummyS2K(S2k.GnuDummyParams parameters) {
		return new S2k(parameters);
	}

	/*
	 * Gets the S2K specifier type.
	 *
	 * @see #SIMPLE
	 * @see #SALTED
	 * @see #SALTED_AND_ITERATED
	 * @see #ARGON_2
	 *
	 * @return type
	 */
	public virtual int Type {
		get {
			return type;
		}
	}

	/*
	 * Gets the {@link HashAlgorithmTags hash algorithm} for this S2K.
	 * Only used for {@link #SIMPLE}, {@link #SALTED}, {@link #SALTED_AND_ITERATED}
	 *
	 * @return hash algorithm
	 */
	public virtual global::Org.BouncyCastle.Bcpg.HashAlgorithmTag HashAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(algorithm);
		}
	}

	/*
	 * Gets the iv/salt to use for the key generation.
	 * The value of this field depends on the S2K {@link #type}:
	 * <ul>
	 *     <li>{@link #SIMPLE}: <pre>null</pre></li>
	 *     <li>{@link #SALTED}: 8 octets</li>
	 *     <li>{@link #SALTED_AND_ITERATED}: 8 octets</li>
	 *     <li>{@link #ARGON_2}: 16 octets</li>
	 * </ul>
	 *
	 * @return IV
	 */
	public virtual byte[] GetIV() {
		return iv;
	}

	/*
	 * Gets the actual (expanded) iteration count.
	 * Only used for {@link #SALTED_AND_ITERATED}.
	 *
	 * @return iteration count
	 */
	public virtual long IterationCount {
		get {
			if (itCount >= 256) {
				return itCount;
			}
			return (16 + (itCount & 15)) << ((itCount >> 4) + EXPBIAS);
		}
	}

	/*
	 * Return the number of passes - only Argon2.
	 *
	 * @return number of passes
	 */
	public virtual int GetPasses() {
		return passes;
	}

	/*
	 * Gets the protection mode - only if GNU_DUMMY_S2K.
	 *
	 * @see #GNU_PROTECTION_MODE_NO_PRIVATE_KEY
	 * @see #GNU_PROTECTION_MODE_DIVERT_TO_CARD
	 *
	 * @return GNU dummy-s2k protection mode
	 */
	public virtual int ProtectionMode {
		get {
			return protectionMode;
		}
	}

	/*
	 * Gets the degree of parallelism - only if ARGON_2.
	 *
	 * @return parallelism
	 */
	public virtual int GetParallelism() {
		return parallelism;
	}

	/*
	 * Gets the memory size exponent - only if ARGON_2.
	 *
	 * @return memory size exponent
	 */
	public virtual int GetMemorySizeExponent() {
		return memorySizeExponent;
	}

	/*
	 * Encode the packet into the given {@link BCPGOutputStream}.
	 * @param out packet output stream
	 * @throws IOException
	 */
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
		case GNU_DUMMY_S2K:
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

	/*
	 * Throw an {@link IllegalArgumentException} if the value cannot be encoded,
	 * otherwise write the value to the output stream.
	 *
	 * @param out     output stream
	 * @param val     value
	 * @param valName name of the value for the error message
	 * @throws IllegalArgumentException if the value cannot be encoded
	 * @throws IOException              potentially thrown by {@link BCPGOutputStream#write(int)}
	 */
	private void WriteOneOctetOrThrow(BcpgOutputStream @out, int val, string valName) {
		if ((val & unchecked((int)0xFFFFFF00)) != 0) {
			throw new System.InvalidOperationException(valName + " not encodable");
		}
		@out.Write(val);
	}

	/*
	 * Parameters for Argon2 S2K.
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-argon2">
	 *     OpenPGP - Argon2</a>
	 */
	public partial class Argon2Params {
		internal readonly byte[] salt;

		internal readonly int passes;

		internal readonly int parallelism;

		internal readonly int memSizeExp;

		/*
		 * Uniformly safe and recommended parameters not tailored to any hardware.
		 * Uses Argon2id, 1 pass, 4 parallelism, 2 GiB RAM.
		 *
		 * @see <a href="https://www.rfc-editor.org/rfc/rfc9106.html#section-4-6.1">RFC 9106: §4. Parameter Choice</a>
		 */
		public Argon2Params() : this(CryptoServicesRegistrar.GetSecureRandom()) {
		}

		/*
		 * Uniformly safe and recommended parameters not tailored to any hardware.
		 * Uses Argon2id, 1 pass, 4 parallelism, 2 GiB RAM.
		 *
		 * @see <a href="https://www.rfc-editor.org/rfc/rfc9106.html#section-4-6.1">RFC 9106: §4. Parameter Choice</a>
		 */
		public Argon2Params(SecureRandom secureRandom) : this(1, 4, 21, secureRandom) {
		}

		/*
		 * Create customized Argon2 S2K parameters.
		 *
		 * @param passes       number of iterations, must be greater than 0
		 * @param parallelism  number of lanes, must be greater 0
		 * @param memSizeExp   exponent for memory consumption, must be between <pre>3 + ⌈log₂p⌉</pre> and <pre>31</pre>
		 * @param secureRandom secure random generator to initialize the salt vector
		 */
		public Argon2Params(int passes, int parallelism, int memSizeExp, SecureRandom secureRandom) : this(MineSalt(secureRandom), passes, parallelism, memSizeExp) {
		}

		/*
		 * Create customized Argon2 S2K parameters.
		 *
		 * @param salt        16 bytes of random salt
		 * @param passes      number of iterations, must be greater than 0
		 * @param parallelism number of lanes, must be greater 0
		 * @param memSizeExp  exponent for memory consumption, must be between <pre>3 + ⌈log₂p⌉</pre> and <pre>31</pre>
		 */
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

		/*
		 * Uniformly safe and recommended parameters not tailored to any hardware.
		 * Uses Argon2id, 1 pass, 4 parallelism, 2 GiB RAM.
		 *
		 * @see <a href="https://www.rfc-editor.org/rfc/rfc9106.html#section-4-6.1">RFC 9106: §4. Parameter Choice</a>
		 */
		public static S2k.Argon2Params UniversallyRecommendedParameters() {
			return new S2k.Argon2Params(1, 4, 21, CryptoServicesRegistrar.GetSecureRandom());
		}

		/*
		 * Recommended parameters for memory constrained environments (64MiB RAM).
		 * Uses Argon2id with 3 passes, 4 lanes and 64 MiB RAM.
		 *
		 * @return safe parameters for memory constrained environments
		 * @see <a href="https://www.rfc-editor.org/rfc/rfc9106.html#section-4-6.2">RFC9106: §4. Parameter Choice</a>
		 */
		public static S2k.Argon2Params MemoryConstrainedParameters() {
			return new S2k.Argon2Params(3, 4, 16, CryptoServicesRegistrar.GetSecureRandom());
		}

		/*
		 * Generate 16 bytes of random salt.
		 *
		 * @param secureRandom random number generator instance
		 * @return salt
		 */
		internal static byte[] MineSalt(SecureRandom secureRandom) {
			byte[] salt = new byte[16];
			secureRandom.NextBytes(salt);
			return salt;
		}

		/*
		 * Return a 16-byte byte array containing the salt <pre>S</pre>.
		 *
		 * @return salt
		 */
		public virtual byte[] GetSalt() {
			return salt;
		}

		/*
		 * Return the number of passes <pre>t</pre>.
		 *
		 * @return number of passes
		 */
		public virtual int Passes {
			get {
				return passes;
			}
		}

		/*
		 * Return the factor of parallelism <pre>p</pre>.
		 *
		 * @return parallelism
		 */
		public virtual int Parallelism {
			get {
				return parallelism;
			}
		}

		/*
		 * Return the exponent indicating the memory size <pre>m</pre>.
		 *
		 * @return memory size exponent
		 */
		public virtual int GetMemSizeExp() {
			return memSizeExp;
		}
	}

	/*
	 * Parameters for the {@link #GNU_DUMMY_S2K} method.
	 *
	 * @see <a href="https://github.com/gpg/gnupg/blob/master/doc/DETAILS#gnu-extensions-to-the-s2k-algorithm">
	 *     GNU extensions to the S2K algorithm</a>
	 */
	public partial class GnuDummyParams {
		internal readonly int protectionMode;

		internal GnuDummyParams(int protectionMode) {
			this.protectionMode = protectionMode;
		}

		/*
		 * Factory method for a GNU Dummy S2K indicating a missing private key.
		 *
		 * @return params
		 */
		public static S2k.GnuDummyParams NoPrivateKey() {
			return new S2k.GnuDummyParams(GnuProtectionModeNoPrivateKey);
		}

		/*
		 * Factory method for a GNU Dummy S2K indicating a private key located on a smart card.
		 *
		 * @return params
		 */
		public static S2k.GnuDummyParams DivertToCard() {
			return new S2k.GnuDummyParams(GnuProtectionModeDivertToCard);
		}

		/*
		 * Factory method for a GNU Dummy S2K indicating an internal private key.
		 *
		 * @return params
		 */
		public static S2k.GnuDummyParams Internal() {
			return new S2k.GnuDummyParams(GnuProtectionModeInternal);
		}

		/*
		 * Return the GNU Dummy S2K protection method.
		 *
		 * @return protection method
		 */
		public virtual int GetProtectionMode() {
			return protectionMode;
		}
	}
}
