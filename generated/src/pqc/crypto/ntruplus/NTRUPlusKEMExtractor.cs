namespace Org.BouncyCastle.Pqc.Crypto.Ntruplus;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;

/// <summary>NTRU+ decapsulation.</summary>
/// <remarks>
/// Not thread safe. The NTRUPlusEngine built here keeps one SHAKE instance in a field, so two
/// threads sharing an extractor interleave its absorb and squeeze phases: the secrets they recover do
/// not match the sender's, and an IllegalStateException from the digest is also possible. Give each
/// thread its own extractor - construction is cheap, roughly a thousandth of a decapsulation. The
/// KEM.Decapsulator that javax.crypto.KEM builds does exactly that, since that API requires
/// decapsulate to be safe for concurrent use.
/// </remarks>
public partial class NtruPlusKemExtractor : IEncapsulatedSecretExtractor {
	private readonly NtruPlusPrivateKeyParameters privateKey;

	private readonly NtruPlusEngine engine;

	public NtruPlusKemExtractor(NtruPlusPrivateKeyParameters privateKey) {
		if (privateKey == null) {
			throw new System.ArgumentNullException(null, "'privateKey' cannot be null");
		}
		this.privateKey = privateKey;
		this.engine = new NtruPlusEngine(privateKey.GetParameters());
	}

	/// <summary>Extract the shared secret from an NTRU+ encapsulation.</summary>
	/// <param name="encapsulation">the encapsulated secret.</param>
	/// <returns>the shared secret.</returns>
	/// <remarks>
	/// <para>
	/// NTRU+ rejects an invalid encapsulation explicitly rather than implicitly: there is no
	/// pseudorandom rejection secret, so an encapsulation that fails the re-encryption check, or is not
	/// a canonical encoding, is refused with an exception instead of yielding a secret.</para><para>Throws <c>IllegalArgumentException</c> if the encapsulation is the wrong length or is rejected.</para>
	/// </remarks>
	public virtual byte[] ExtractSecret(byte[] encapsulation) {
		if (encapsulation.Length != EncapsulationLength) {
			throw new System.ArgumentException("encapsulation wrong length");
		}
		byte[] ss = new byte[NtruPlusEngine.SSBytes];
		if (engine.Crypto_kem_dec(ss, 0, encapsulation, 0, privateKey.GetEncoded(), 0) != 0) {
			Arrays.Clear(ss);
			throw new System.ArgumentException("invalid encapsulation");
		}
		return ss;
	}

	public virtual int EncapsulationLength {
		get {
			return privateKey.GetParameters().CiphertextBytes;
		}
	}
}
