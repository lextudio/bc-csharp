namespace Org.BouncyCastle.Pqc.Crypto.Uov;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class UovPublicKeyParameters : UovKeyParameters {
	private readonly byte[] encoded;

	public UovPublicKeyParameters(UovParameters @params, byte[] encoded) : base(false, @params) {
		if (encoded == null) {
			throw new System.ArgumentNullException(null, "encoded cannot be null");
		}
		if (encoded.Length != @params.PublicKeyBytes) {
			throw new System.ArgumentException("public key encoding wrong length for " + @params.Name);
		}
		this.encoded = Arrays.Clone(encoded);
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(encoded);
		}
	}

	/// <summary>
	/// Package-private read-only view of the encoded key. Returns the
	/// internal byte[] without cloning so the engine can avoid allocating
	/// multi-MB defensive copies per verify call. Callers MUST treat the
	/// returned array as read-only; never mutate, never expose.
	/// </summary>
	internal virtual byte[] BorrowEncoded() {
		return encoded;
	}
}
