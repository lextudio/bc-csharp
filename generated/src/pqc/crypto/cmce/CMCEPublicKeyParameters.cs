namespace Org.BouncyCastle.Pqc.Crypto.Cmce;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <remarks>
/// Deprecated. the standardised Classic McEliece KEM (ISO/IEC 18033-2:2006/Amd 2:2026) is now provided under org.bouncycastle.crypto and org.bouncycastle.jcajce (see org.bouncycastle.crypto.params.CMCEParameters and org.bouncycastle.jcajce.spec.CMCEParameterSpec). This is the legacy NIST round 3 (non-pc, incl. mceliece348864) implementation, retained for backwards compatibility.
/// </remarks>
public partial class CmcePublicKeyParameters : CmceKeyParameters {
	private readonly byte[] publicKey;

	public virtual byte[] PublicKey {
		get {
			return Arrays.Clone(publicKey);
		}
	}

	public virtual byte[] Encoded {
		get {
			return PublicKey;
		}
	}

	public CmcePublicKeyParameters(CmceParameters @params, byte[] publicKey) : base(false, @params) {
		if (publicKey.Length != @params.GetEngine().GetPublicKeySize()) {
			throw new System.ArgumentException("'publicKey' has invalid length");
		}
		this.publicKey = Arrays.Clone(publicKey);
	}
}
