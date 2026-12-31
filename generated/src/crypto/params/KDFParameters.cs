namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using IDerivationParameters = Org.BouncyCastle.Crypto.IDerivationParameters;

/// <summary>
/// Parameters for the key derivation functions that derive keying material from a shared secret and
/// an optional block of additional input: KDF1 and KDF2 of IEEE P1363a / ISO 18033-2 (KDF2 being the
/// ANSI X9.63 KDF, where the additional input is the SharedInfo), and the NIST SP 800-56A concatenation
/// KDF (where it is the OtherInfo).
/// </summary>
/// <remarks>For historical reasons the additional input is referred to as the "IV".</remarks>
public partial class KdfParameters : IDerivationParameters {
	internal byte[] iv;

	internal byte[] shared;

	/// <summary>Base constructor.</summary>
	/// <param name="shared">the shared secret the keying material is derived from.</param>
	/// <param name="iv">the additional input to the key derivation function, or null if there is none.</param>
	/// <remarks>Throws <c>NullPointerException</c> if shared is null.</remarks>
	public KdfParameters(byte[] shared, byte[] iv) {
		if (shared == null) {
			throw new System.ArgumentNullException(null, "'shared' cannot be null");
		}
		this.shared = shared;
		this.iv = iv;
	}

	/// <summary>Return the shared secret the keying material is derived from.</summary>
	/// <value>the shared secret, never null.</value>
	public virtual byte[] SharedSecret {
		get {
			// TODO Consider returning a clone (and cloning in the constructor)
			return shared;
		}
	}

	/// <summary>Return the additional input to the key derivation function.</summary>
	/// <value>the additional input, or null if there is none.</value>
	public virtual byte[] IV {
		get {
			// TODO Consider returning a clone (and cloning in the constructor)
			return iv;
		}
	}
}
