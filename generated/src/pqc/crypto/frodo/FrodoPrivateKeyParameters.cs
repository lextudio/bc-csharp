namespace Org.BouncyCastle.Pqc.Crypto.Frodo;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <remarks>
/// Deprecated. the standardised FrodoKEM (ISO/IEC 18033-2:2006/Amd 2:2026) is now provided under org.bouncycastle.crypto and org.bouncycastle.jcajce (see FrodoKEMParameters / FrodoKEMParameterSpec). This is the legacy NIST round 3 (unsalted, eFrodoKEM) implementation, retained for backwards compatibility.
/// </remarks>
public partial class FrodoPrivateKeyParameters : FrodoKeyParameters {
	private byte[] privateKey;

	public virtual byte[] PrivateKey {
		get {
			return Arrays.Clone(privateKey);
		}
	}

	public FrodoPrivateKeyParameters(FrodoParameters @params, byte[] privateKey) : base(true, @params) {
		if (privateKey.Length != @params.Engine.PrivateKeySize) {
			throw new System.ArgumentException("'privateKey' has invalid length");
		}
		this.privateKey = Arrays.Clone(privateKey);
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(privateKey);
		}
	}
}
