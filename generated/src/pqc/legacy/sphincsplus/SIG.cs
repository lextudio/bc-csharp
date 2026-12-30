namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;

internal partial class SIG {
	private readonly byte[] r;

	private readonly SIG_Fors[] sig_fors;

	private readonly SIG_Xmss[] sig_ht;

	public SIG(int n, int k, int a, int d, int hPrime, int wots_len, byte[] signature) {
		this.r = new byte[n];
		JavaSystem.Arraycopy(signature, 0, r, 0, n);
		this.sig_fors = new SIG_Fors[k];
		int offset = n;
		for (int i = 0; i != k; i++) {
			byte[] sk = new byte[n];
			JavaSystem.Arraycopy(signature, offset, sk, 0, n);
			offset += n;
			byte[][] authPath = new byte[a][];
			for (int j = 0; j != a; j++) {
				authPath[j] = new byte[n];
				JavaSystem.Arraycopy(signature, offset, authPath[j], 0, n);
				offset += n;
			}
			sig_fors[i] = new SIG_Fors(sk, authPath);
		}
		sig_ht = new SIG_Xmss[d];
		for (int i = 0; i != d; i++) {
			byte[] sig = new byte[wots_len * n];
			JavaSystem.Arraycopy(signature, offset, sig, 0, sig.Length);
			offset += sig.Length;
			byte[][] authPath = new byte[hPrime][];
			for (int j = 0; j != hPrime; j++) {
				authPath[j] = new byte[n];
				JavaSystem.Arraycopy(signature, offset, authPath[j], 0, n);
				offset += n;
			}
			sig_ht[i] = new SIG_Xmss(sig, authPath);
		}
		if (offset != signature.Length) {
			throw new System.ArgumentException("signature wrong length");
		}
	}

	public virtual byte[] R {
		get {
			return r;
		}
	}

	public virtual SIG_Fors[] GetSIG_FORS() {
		return sig_fors;
	}

	public virtual SIG_Xmss[] GetSIG_HT() {
		return sig_ht;
	}
}
