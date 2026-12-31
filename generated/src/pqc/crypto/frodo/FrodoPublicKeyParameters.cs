namespace Org.BouncyCastle.Pqc.Crypto.Frodo;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <remarks>
/// Deprecated. the standardised FrodoKEM (ISO/IEC 18033-2:2006/Amd 2:2026) is now provided under org.bouncycastle.crypto and org.bouncycastle.jcajce (see FrodoKEMParameters / FrodoKEMParameterSpec). This is the legacy NIST round 3 (unsalted, eFrodoKEM) implementation, retained for backwards compatibility.
/// </remarks>
public partial class FrodoPublicKeyParameters : FrodoKeyParameters {
	public byte[] publicKey;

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

	public FrodoPublicKeyParameters(FrodoParameters @params, byte[] publicKey) : base(false, @params) {
		if (publicKey.Length != @params.Engine.PublicKeySize) {
			throw new System.ArgumentException("'publicKey' has invalid length");
		}
		this.publicKey = Arrays.Clone(publicKey);
	}
}
