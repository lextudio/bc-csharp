namespace Org.BouncyCastle.Pqc.Crypto.Cmce;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <remarks>
/// Deprecated. the standardised Classic McEliece KEM (ISO/IEC 18033-2:2006/Amd 2:2026) is now provided under org.bouncycastle.crypto and org.bouncycastle.jcajce (see org.bouncycastle.crypto.params.CMCEParameters and org.bouncycastle.jcajce.spec.CMCEParameterSpec). This is the legacy NIST round 3 (non-pc, incl. mceliece348864) implementation, retained for backwards compatibility.
/// </remarks>
public partial class CmcePrivateKeyParameters : CmceKeyParameters {
	private readonly byte[] privateKey;

	public virtual byte[] PrivateKey {
		get {
			return Arrays.Clone(privateKey);
		}
	}

	public CmcePrivateKeyParameters(CmceParameters @params, byte[] privateKey) : base(true, @params) {
		this.privateKey = Arrays.Clone(privateKey);
	}

	public CmcePrivateKeyParameters(CmceParameters @params, byte[] delta, byte[] C, byte[] g, byte[] alpha, byte[] s) : base(true, @params) {
		int sk_size = delta.Length + C.Length + g.Length + alpha.Length + s.Length;
		privateKey = new byte[sk_size];
		int offset = 0;
		JavaSystem.Arraycopy(delta, 0, privateKey, offset, delta.Length);
		offset += delta.Length;
		JavaSystem.Arraycopy(C, 0, privateKey, offset, C.Length);
		offset += C.Length;
		JavaSystem.Arraycopy(g, 0, privateKey, offset, g.Length);
		offset += g.Length;
		JavaSystem.Arraycopy(alpha, 0, privateKey, offset, alpha.Length);
		offset += alpha.Length;
		JavaSystem.Arraycopy(s, 0, privateKey, offset, s.Length);
	}

	public virtual byte[] ReconstructPublicKey() {
		CmceEngine engine = Parameters.GetEngine();
		return engine.Generate_public_key_from_private_key(privateKey);
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(privateKey);
		}
	}

	public virtual byte[] GetDelta() {
		return Arrays.CopyOfRange(privateKey, 0, 32);
	}

	public virtual byte[] GetC() {
		return Arrays.CopyOfRange(privateKey, 32, 32 + 8);
	}

	public virtual byte[] GetG() {
		return Arrays.CopyOfRange(privateKey, 40, 40 + Parameters.T * 2);
	}

	public virtual byte[] GetAlpha() {
		return Arrays.CopyOfRange(privateKey, 40 + Parameters.T * 2, privateKey.Length - 32);
	}

	public virtual byte[] GetS() {
		return Arrays.CopyOfRange(privateKey, privateKey.Length - 32, privateKey.Length);
	}
}
