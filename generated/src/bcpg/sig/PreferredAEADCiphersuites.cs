namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using IAeadAlgorithmTags = Org.BouncyCastle.Bcpg.IAeadAlgorithmTags;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;

/// <summary>
/// Signature Subpacket containing the AEAD cipher suites (AEAD algorithm, Symmetric Key Algorithm pairs)
/// preferred by the key holder's implementation.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-aead-ciphersuites"/>
public partial class PreferredAeadCiphersuites : PreferredAlgorithms {
	private readonly PreferredAeadCiphersuites.Combination[] algorithms;

	/// <summary>AES-128 + OCB is a MUST implement and is therefore implicitly supported.</summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-aead-ciphersuites"/>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html"/>
	private static readonly PreferredAeadCiphersuites.Combination AES_128_OCB = new PreferredAeadCiphersuites.Combination(ISymmetricKeyAlgorithmTags.Aes128, IAeadAlgorithmTags.Ocb);

	public static PreferredAeadCiphersuites DEFAULT() {
		return new PreferredAeadCiphersuites(false, new PreferredAeadCiphersuites.Combination[] { AES_128_OCB });
	}

	/// <summary>Create a new PreferredAEADAlgorithms signature subpacket from raw data.</summary>
	/// <param name="critical">whether the subpacket is critical</param>
	/// <param name="isLongLength">whether the subpacket uses long length encoding</param>
	/// <param name="data">raw data</param>
	public PreferredAeadCiphersuites(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PreferredAeadAlgorithms), critical, isLongLength, RequireEven(data)) {
		this.algorithms = ParseCombinations(data);
	}

	/// <summary>Create a new PreferredAEADAlgorithm signature subpacket.</summary>
	/// <param name="critical">whether the subpacket is critical</param>
	/// <param name="combinations">list of combinations, with the most preferred option first</param>
	public PreferredAeadCiphersuites(bool critical, PreferredAeadCiphersuites.Combination[] combinations) : this(critical, false, EncodeCombinations(combinations)) {
	}

	/// <summary>Unmarshall a byte array into a list of algorithm combinations.</summary>
	/// <param name="data">marshalled bytes</param>
	/// <returns>unmarshalled list</returns>
	private static PreferredAeadCiphersuites.Combination[] ParseCombinations(byte[] data) {
		PreferredAeadCiphersuites.Combination[] algorithms = new PreferredAeadCiphersuites.Combination[data.Length / 2];
		for (int i = 0; i < algorithms.Length; i++) {
			algorithms[i] = new PreferredAeadCiphersuites.Combination((sbyte)data[i * 2], (sbyte)data[i * 2 + 1]);
		}
		return algorithms;
	}

	/// <summary>Marshall the list of combinations into a byte array.</summary>
	/// <param name="combinations">list of algorithm combinations</param>
	/// <returns>marshalled byte array</returns>
	private static byte[] EncodeCombinations(PreferredAeadCiphersuites.Combination[] combinations) {
		byte[] encoding = new byte[combinations.Length * 2];
		for (int i = 0; i < combinations.Length; i++) {
			PreferredAeadCiphersuites.Combination combination = combinations[i];
			encoding[i * 2] = (byte)(combination.SymmetricAlgorithm & 0xff);
			encoding[i * 2 + 1] = (byte)(combination.AeadAlgorithm & 0xff);
		}
		return encoding;
	}

	/// <summary>Return true, if the given algorithm combination is supported (explicitly or implicitly).</summary>
	/// <param name="combination">combination</param>
	/// <returns>true, if the combination is supported, false otherwise</returns>
	public virtual bool IsSupported(PreferredAeadCiphersuites.Combination combination) {
		return Contains(combination, Algorithms);
	}

	private static bool Contains(PreferredAeadCiphersuites.Combination combination, PreferredAeadCiphersuites.Combination[] combinations) {
		for (int i = 0; i != combinations.Length; i++) {
			PreferredAeadCiphersuites.Combination supported = combinations[i];
			if (supported.Equals(combination)) {
				return true;
			}
		}
		return false;
	}

	/// <summary>
	/// Return AEAD algorithm preferences. The most preferred option comes first.
	/// This method returns the combinations as they are listed in the packet, possibly excluding implicitly supported
	/// combinations.
	/// </summary>
	/// <value>explicitly supported algorithm combinations</value>
	public virtual PreferredAeadCiphersuites.Combination[] RawAlgorithms {
		get {
			PreferredAeadCiphersuites.Combination[] copy = new PreferredAeadCiphersuites.Combination[algorithms.Length];
			JavaSystem.Arraycopy(algorithms, 0, copy, 0, algorithms.Length);
			return copy;
		}
	}

	/// <summary>Returns AEAD algorithm preferences, including implicitly supported algorithm combinations.</summary>
	/// <value>all supported algorithm combinations</value>
	public virtual PreferredAeadCiphersuites.Combination[] Algorithms {
		get {
			if (!Contains(AES_128_OCB, algorithms)) {
				// AES128 + OCB is MUST implement and implicitly supported
				PreferredAeadCiphersuites.Combination[] withImplicitOptionAppended = new PreferredAeadCiphersuites.Combination[algorithms.Length + 1];
				JavaSystem.Arraycopy(algorithms, 0, withImplicitOptionAppended, 0, algorithms.Length);
				withImplicitOptionAppended[algorithms.Length] = AES_128_OCB;
				return withImplicitOptionAppended;
			}
			return RawAlgorithms;
		}
	}

	private static byte[] RequireEven(byte[] encodedCombinations) {
		if (encodedCombinations.Length % 2 != 0) {
			throw new System.ArgumentException("Even number of bytes expected.");
		}
		return encodedCombinations;
	}

	/// <summary>
	/// Return a <see cref="PreferredAeadCiphersuites.Builder"/> for constructing a <see cref="PreferredAeadCiphersuites"/> packet.
	/// </summary>
	/// <param name="isCritical">true if the packet is considered critical.</param>
	/// <returns>builder</returns>
	public static PreferredAeadCiphersuites.Builder DoBuilder(bool isCritical) {
		return new PreferredAeadCiphersuites.Builder(isCritical);
	}

	public sealed partial class Builder {
		internal readonly List<PreferredAeadCiphersuites.Combination> combinations = new ArrayList<PreferredAeadCiphersuites.Combination>();

		internal readonly bool isCritical;

		internal Builder(bool isCritical) {
			this.isCritical = isCritical;
		}

		/// <summary>Add a combination of cipher- and AEAD algorithm to the list of supported ciphersuites.</summary>
		/// <seealso cref="ISymmetricKeyAlgorithmTags"/>
		/// <seealso cref="IAeadAlgorithmTags"/>
		/// <param name="symmetricAlgorithmId">symmetric cipher algorithm ID</param>
		/// <param name="aeadAlgorithmId">AEAD algorithm ID</param>
		/// <returns>builder</returns>
		public PreferredAeadCiphersuites.Builder AddCombination(int symmetricAlgorithmId, int aeadAlgorithmId) {
			combinations.Add(new PreferredAeadCiphersuites.Combination(symmetricAlgorithmId, aeadAlgorithmId));
			return this;
		}

		/// <summary>Build a <see cref="PreferredAeadCiphersuites"/> from this builder.</summary>
		/// <returns>finished packet</returns>
		public PreferredAeadCiphersuites Build() {
			return new PreferredAeadCiphersuites(isCritical, (PreferredAeadCiphersuites.Combination[])combinations.ToArray<PreferredAeadCiphersuites.Combination>(new PreferredAeadCiphersuites.Combination[0]));
		}
	}

	/// <summary>
	/// Algorithm combination of a <see cref="ISymmetricKeyAlgorithmTags"/> and a <see cref="IAeadAlgorithmTags"/>.
	/// </summary>
	public partial class Combination {
		internal readonly int symmetricAlgorithm;

		internal readonly int aeadAlgorithm;

		/// <summary>
		/// Create a new algorithm combination from a <see cref="ISymmetricKeyAlgorithmTags"/> and a <see cref="IAeadAlgorithmTags"/>.
		/// </summary>
		/// <param name="symmetricAlgorithmTag">symmetric algorithm tag</param>
		/// <param name="aeadAlgorithmTag">aead algorithm tag</param>
		public Combination(int symmetricAlgorithmTag, int aeadAlgorithmTag) {
			this.symmetricAlgorithm = symmetricAlgorithmTag;
			this.aeadAlgorithm = aeadAlgorithmTag;
		}

		/// <summary>Return the symmetric algorithm tag.</summary>
		/// <value>symmetric algorithm</value>
		public virtual int SymmetricAlgorithm {
			get {
				return symmetricAlgorithm;
			}
		}

		/// <summary>Return the AEAD algorithm tag.</summary>
		/// <value>aead algorithm</value>
		public virtual int AeadAlgorithm {
			get {
				return aeadAlgorithm;
			}
		}

		public override bool Equals(object o) {
			if (o == null) {
				return false;
			}
			if ((object)this == (object)o) {
				return true;
			}
			if (!(o is PreferredAeadCiphersuites.Combination)) {
				return false;
			}
			PreferredAeadCiphersuites.Combination other = (PreferredAeadCiphersuites.Combination)o;
			return SymmetricAlgorithm == other.SymmetricAlgorithm && AeadAlgorithm == other.AeadAlgorithm;
		}

		public override int GetHashCode() {
			return 13 * SymmetricAlgorithm + 17 * AeadAlgorithm;
		}
	}
}
