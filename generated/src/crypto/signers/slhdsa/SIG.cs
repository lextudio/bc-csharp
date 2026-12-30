namespace Org.BouncyCastle.Crypto.Signers.SlhDsa;

using Sharpen;

internal partial class Sig {
	private readonly byte[] r;

	private readonly Sig_Fors[] sig_fors;

	private readonly Sig_Xmss[] sig_ht;

	public Sig(int n, int k, int a, int d, int hPrime, int wots_len, byte[] signature) {
		this.r = new byte[n];
		JavaSystem.Arraycopy(signature, 0, r, 0, n);
		this.sig_fors = new Sig_Fors[k];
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
			sig_fors[i] = new Sig_Fors(sk, authPath);
		}
		sig_ht = new Sig_Xmss[d];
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
			sig_ht[i] = new Sig_Xmss(sig, authPath);
		}
		if (offset != signature.Length) {
			throw new System.ArgumentException("signature wrong length");
		}
	}

	public virtual byte[] GetR() {
		return r;
	}

	public virtual Sig_Fors[] GetSIG_FORS() {
		return sig_fors;
	}

	public virtual Sig_Xmss[] GetSIG_HT() {
		return sig_ht;
	}
}
