namespace Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;

using Org.BouncyCastle.Sharpen;

internal partial class PolyVecL {
	internal Poly[] vec;

	private DilithiumEngine engine;

	private int mode;

	private int polyVecBytes;

	private int dilithiumL;

	private int dilithiumK;

	public PolyVecL(DilithiumEngine engine) {
		this.engine = engine;
		this.mode = engine.GetDilithiumMode();
		this.dilithiumL = engine.GetDilithiumL();
		this.dilithiumK = engine.GetDilithiumK();
		this.vec = new Poly[dilithiumL];
		for (int i = 0; i < dilithiumL; i++) {
			vec[i] = new Poly(engine);
		}
	}

	public PolyVecL() {
		throw new System.Exception("Requires Parameter");
	}

	public virtual Poly GetVectorIndex(int i) {
		return vec[i];
	}

	public virtual void ExpandMatrix(byte[] rho, int i) {
		int j;
		for (j = 0; j < dilithiumL; j++) {
			vec[j].UniformBlocks(rho, unchecked((ushort)((short)((i << 8) + j))));
		}
	}

	public virtual void UniformEta(byte[] seed, short nonce) {
		int i;
		short n = nonce;
		for (i = 0; i < dilithiumL; ++i) {
			GetVectorIndex(i).UniformEta(seed, unchecked((ushort)(n++)));
		}
	}

	public virtual void CopyPolyVecL(PolyVecL outPoly) {
		for (int i = 0; i < dilithiumL; i++) {
			for (int j = 0; j < DilithiumEngine.DilithiumN; j++) {
				outPoly.GetVectorIndex(i).SetCoeffIndex(j, this.GetVectorIndex(i).GetCoeffIndex(j));
			}
		}
	}

	public virtual void PolyVecNtt() {
		int i;
		for (i = 0; i < dilithiumL; ++i) {
			this.vec[i].PolyNtt();
		}
	}

	public virtual void UniformGamma1(byte[] seed, short nonce) {
		int i;
		for (i = 0; i < dilithiumL; ++i) {
			this.GetVectorIndex(i).UniformGamma1(seed, unchecked((ushort)((short)(dilithiumL * nonce + i))));
		}
	}

	public virtual void PointwisePolyMontgomery(Poly a, PolyVecL v) {
		for (int i = 0; i < dilithiumL; ++i) {
			this.GetVectorIndex(i).PointwiseMontgomery(a, v.GetVectorIndex(i));
		}
	}

	public virtual void InvNttToMont() {
		for (int i = 0; i < dilithiumL; ++i) {
			this.GetVectorIndex(i).InvNttToMont();
		}
	}

	public virtual void AddPolyVecL(PolyVecL v) {
		for (int i = 0; i < dilithiumL; ++i) {
			this.GetVectorIndex(i).AddPoly(v.GetVectorIndex(i));
		}
	}

	public virtual void Reduce() {
		for (int i = 0; i < dilithiumL; ++i) {
			this.GetVectorIndex(i).Reduce();
		}
	}

	public virtual bool CheckNorm(int bound) {
		for (int i = 0; i < dilithiumL; ++i) {
			if (this.GetVectorIndex(i).CheckNorm(bound)) {
				return true;
			}
		}
		return false;
	}

	public override string ToString() {
		string @out = "\n[";
		for (int i = 0; i < dilithiumL; i++) {
			@out += "Inner Matrix " + i + " " + this.GetVectorIndex(i).ToString();
			if (i == dilithiumL - 1) {
				continue;
			}
			@out += ",\n";
		}
		@out += "]";
		return @out;
	}

	public virtual string ToString(string name) {
		return name + ": " + this.ToString();
	}
}
