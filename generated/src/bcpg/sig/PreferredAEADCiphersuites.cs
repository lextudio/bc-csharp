namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using IAeadAlgorithmTags = Org.BouncyCastle.Bcpg.IAeadAlgorithmTags;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;

/*
 * Signature Subpacket containing the AEAD cipher suites (AEAD algorithm, Symmetric Key Algorithm pairs)
 * preferred by the key holder's implementation.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-aead-ciphersuites">
 *     OpenPGP - Preferred AEAD Ciphersuites</a>
 */
public partial class PreferredAeadCiphersuites : PreferredAlgorithms {
	private readonly PreferredAeadCiphersuites.Combination[] algorithms;

	/*
	 * AES-128 + OCB is a MUST implement and is therefore implicitly supported.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-aead-ciphersuites">
	 * OpenPGP - Preferred AEAD Ciphersuites</a>
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html">
	 * OpenPGP - Preferred AEAD Ciphersuites</a>
	 */
	private static readonly PreferredAeadCiphersuites.Combination AES_128_OCB = new PreferredAeadCiphersuites.Combination(ISymmetricKeyAlgorithmTags.AES_128, IAeadAlgorithmTags.OCB);

	public static PreferredAeadCiphersuites DEFAULT() {
		return new PreferredAeadCiphersuites(false, new PreferredAeadCiphersuites.Combination[] { AES_128_OCB });
	}

	/*
	 * Create a new PreferredAEADAlgorithms signature subpacket from raw data.
	 *
	 * @param critical     whether the subpacket is critical
	 * @param isLongLength whether the subpacket uses long length encoding
	 * @param data         raw data
	 */
	public PreferredAeadCiphersuites(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PREFERRED_AEAD_ALGORITHMS), critical, isLongLength, RequireEven(data)) {
		this.algorithms = ParseCombinations(data);
	}

	/*
	 * Create a new PreferredAEADAlgorithm signature subpacket.
	 *
	 * @param critical     whether the subpacket is critical
	 * @param combinations list of combinations, with the most preferred option first
	 */
	public PreferredAeadCiphersuites(bool critical, PreferredAeadCiphersuites.Combination[] combinations) : this(critical, false, EncodeCombinations(combinations)) {
	}

	/*
	 * Unmarshall a byte array into a list of algorithm combinations.
	 *
	 * @param data marshalled bytes
	 * @return unmarshalled list
	 */
	private static PreferredAeadCiphersuites.Combination[] ParseCombinations(byte[] data) {
		PreferredAeadCiphersuites.Combination[] algorithms = new PreferredAeadCiphersuites.Combination[data.Length / 2];
		for (int i = 0; i < algorithms.Length; i++) {
			algorithms[i] = new PreferredAeadCiphersuites.Combination((sbyte)data[i * 2], (sbyte)data[i * 2 + 1]);
		}
		return algorithms;
	}

	/*
	 * Marshall the list of combinations into a byte array.
	 *
	 * @param combinations list of algorithm combinations
	 * @return marshalled byte array
	 */
	private static byte[] EncodeCombinations(PreferredAeadCiphersuites.Combination[] combinations) {
		byte[] encoding = new byte[combinations.Length * 2];
		for (int i = 0; i < combinations.Length; i++) {
			PreferredAeadCiphersuites.Combination combination = combinations[i];
			encoding[i * 2] = (byte)(combination.GetSymmetricAlgorithm() & 0xff);
			encoding[i * 2 + 1] = (byte)(combination.GetAeadAlgorithm() & 0xff);
		}
		return encoding;
	}

	/*
	 * Return true, if the given algorithm combination is supported (explicitly or implicitly).
	 *
	 * @param combination combination
	 * @return true, if the combination is supported, false otherwise
	 */
	public virtual bool IsSupported(PreferredAeadCiphersuites.Combination combination) {
		return Contains(combination, GetAlgorithms());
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

	/*
	 * Return AEAD algorithm preferences. The most preferred option comes first.
	 * This method returns the combinations as they are listed in the packet, possibly excluding implicitly supported
	 * combinations.
	 *
	 * @return explicitly supported algorithm combinations
	 */
	public virtual PreferredAeadCiphersuites.Combination[] GetRawAlgorithms() {
		PreferredAeadCiphersuites.Combination[] copy = new PreferredAeadCiphersuites.Combination[algorithms.Length];
		JavaSystem.Arraycopy(algorithms, 0, copy, 0, algorithms.Length);
		return copy;
	}

	/*
	 * Returns AEAD algorithm preferences, including implicitly supported algorithm combinations.
	 *
	 * @return all supported algorithm combinations
	 */
	public virtual PreferredAeadCiphersuites.Combination[] GetAlgorithms() {
		if (!Contains(AES_128_OCB, algorithms)) {
			// AES128 + OCB is MUST implement and implicitly supported
			PreferredAeadCiphersuites.Combination[] withImplicitOptionAppended = new PreferredAeadCiphersuites.Combination[algorithms.Length + 1];
			JavaSystem.Arraycopy(algorithms, 0, withImplicitOptionAppended, 0, algorithms.Length);
			withImplicitOptionAppended[algorithms.Length] = AES_128_OCB;
			return withImplicitOptionAppended;
		}
		return GetRawAlgorithms();
	}

	private static byte[] RequireEven(byte[] encodedCombinations) {
		if (encodedCombinations.Length % 2 != 0) {
			throw new System.ArgumentException("Even number of bytes expected.");
		}
		return encodedCombinations;
	}

	/*
	 * Return a {@link Builder} for constructing a {@link PreferredAEADCiphersuites} packet.
	 * @param isCritical true if the packet is considered critical.
	 * @return builder
	 */
	public static PreferredAeadCiphersuites.Builder DoBuilder(bool isCritical) {
		return new PreferredAeadCiphersuites.Builder(isCritical);
	}

	public sealed partial class Builder {
		internal readonly List<PreferredAeadCiphersuites.Combination> combinations = new ArrayList<PreferredAeadCiphersuites.Combination>();

		internal readonly bool isCritical;

		internal Builder(bool isCritical) {
			this.isCritical = isCritical;
		}

		/*
		 * Add a combination of cipher- and AEAD algorithm to the list of supported ciphersuites.
		 * @see SymmetricKeyAlgorithmTags for cipher algorithms
		 * @see AEADAlgorithmTags for AEAD algorithms
		 * @param symmetricAlgorithmId symmetric cipher algorithm ID
		 * @param aeadAlgorithmId AEAD algorithm ID
		 * @return builder
		 */
		public PreferredAeadCiphersuites.Builder AddCombination(int symmetricAlgorithmId, int aeadAlgorithmId) {
			combinations.Add(new PreferredAeadCiphersuites.Combination(symmetricAlgorithmId, aeadAlgorithmId));
			return this;
		}

		/*
		 * Build a {@link PreferredAEADCiphersuites} from this builder.
		 * @return finished packet
		 */
		public PreferredAeadCiphersuites Build() {
			return new PreferredAeadCiphersuites(isCritical, (PreferredAeadCiphersuites.Combination[])combinations.ToArray<PreferredAeadCiphersuites.Combination>(new PreferredAeadCiphersuites.Combination[0]));
		}
	}

	/*
	 * Algorithm combination of a {@link SymmetricKeyAlgorithmTags} and a {@link AEADAlgorithmTags}.
	 */
	public partial class Combination {
		internal readonly int symmetricAlgorithm;

		internal readonly int aeadAlgorithm;

		/*
		 * Create a new algorithm combination from a {@link SymmetricKeyAlgorithmTags} and a {@link AEADAlgorithmTags}.
		 *
		 * @param symmetricAlgorithmTag symmetric algorithm tag
		 * @param aeadAlgorithmTag      aead algorithm tag
		 */
		public Combination(int symmetricAlgorithmTag, int aeadAlgorithmTag) {
			this.symmetricAlgorithm = symmetricAlgorithmTag;
			this.aeadAlgorithm = aeadAlgorithmTag;
		}

		/*
		 * Return the symmetric algorithm tag.
		 *
		 * @return symmetric algorithm
		 */
		public virtual int GetSymmetricAlgorithm() {
			return symmetricAlgorithm;
		}

		/*
		 * Return the AEAD algorithm tag.
		 *
		 * @return aead algorithm
		 */
		public virtual int GetAeadAlgorithm() {
			return aeadAlgorithm;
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
			return GetSymmetricAlgorithm() == other.GetSymmetricAlgorithm() && GetAeadAlgorithm() == other.GetAeadAlgorithm();
		}

		public override int GetHashCode() {
			return 13 * GetSymmetricAlgorithm() + 17 * GetAeadAlgorithm();
		}
	}
}
