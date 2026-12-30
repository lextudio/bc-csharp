namespace Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;

using Org.BouncyCastle.Sharpen;

internal partial class PolyVecK {
	internal Poly[] vec;

	private DilithiumEngine engine;

	private int mode;

	private int polyVecBytes;

	private int dilithiumK;

	private int dilithiumL;

	public PolyVecK(DilithiumEngine engine) {
		this.engine = engine;
		this.mode = engine.GetDilithiumMode();
		this.dilithiumK = engine.GetDilithiumK();
		this.dilithiumL = engine.GetDilithiumL();
		this.vec = new Poly[dilithiumK];
		for (int i = 0; i < dilithiumK; i++) {
			vec[i] = new Poly(engine);
		}
	}

	public PolyVecK() {
		throw new System.Exception("Requires Parameter");
	}

	public virtual Poly GetVectorIndex(int i) {
		return vec[i];
	}

	public virtual void SetVectorIndex(int i, Poly p) {
		this.vec[i] = p;
	}

	public virtual void UniformEta(byte[] seed, short nonce) {
		int i;
		short n = nonce;
		for (i = 0; i < dilithiumK; ++i) {
			GetVectorIndex(i).UniformEta(seed, unchecked((ushort)(n++)));
		}
	}

	public virtual void Reduce() {
		for (int i = 0; i < dilithiumK; ++i) {
			this.GetVectorIndex(i).Reduce();
		}
	}

	public virtual void InvNttToMont() {
		for (int i = 0; i < dilithiumK; ++i) {
			this.GetVectorIndex(i).InvNttToMont();
		}
	}

	public virtual void AddPolyVecK(PolyVecK b) {
		for (int i = 0; i < dilithiumK; ++i) {
			this.GetVectorIndex(i).AddPoly(b.GetVectorIndex(i));
		}
	}

	public virtual void ConditionalAddQ() {
		for (int i = 0; i < dilithiumK; ++i) {
			this.GetVectorIndex(i).ConditionalAddQ();
		}
	}

	public virtual void Power2Round(PolyVecK pvk) {
		for (int i = 0; i < dilithiumK; ++i) {
			this.GetVectorIndex(i).Power2Round(pvk.GetVectorIndex(i));
		}
	}

	public virtual void PolyVecNtt() {
		int i;
		for (i = 0; i < dilithiumK; ++i) {
			this.vec[i].PolyNtt();
		}
	}

	public virtual void Decompose(PolyVecK v) {
		for (int i = 0; i < dilithiumK; ++i) {
			this.GetVectorIndex(i).Decompose(v.GetVectorIndex(i));
		}
	}

	public virtual byte[] PackW1() {
		byte[] @out = new byte[dilithiumK * engine.GetDilithiumPolyW1PackedBytes()];
		int i;
		for (i = 0; i < dilithiumK; ++i) {
			JavaSystem.Arraycopy(this.GetVectorIndex(i).W1Pack(), 0, @out, i * engine.GetDilithiumPolyW1PackedBytes(), engine.GetDilithiumPolyW1PackedBytes());
		}
		return @out;
	}

	public virtual void PointwisePolyMontgomery(Poly a, PolyVecK v) {
		for (int i = 0; i < dilithiumK; ++i) {
			this.GetVectorIndex(i).PointwiseMontgomery(a, v.GetVectorIndex(i));
		}
	}

	public virtual void Subtract(PolyVecK inpVec) {
		for (int i = 0; i < dilithiumK; ++i) {
			this.GetVectorIndex(i).Subtract(inpVec.GetVectorIndex(i));
		}
	}

	public virtual bool CheckNorm(int bound) {
		for (int i = 0; i < dilithiumK; ++i) {
			if (this.GetVectorIndex(i).CheckNorm(bound)) {
				return true;
			}
		}
		return false;
	}

	public virtual int MakeHint(PolyVecK v0, PolyVecK v1) {
		int i;
		int s = 0;
		for (i = 0; i < dilithiumK; ++i) {
			s += this.GetVectorIndex(i).PolyMakeHint(v0.GetVectorIndex(i), v1.GetVectorIndex(i));
		}
		return s;
	}

	public virtual void UseHint(PolyVecK u, PolyVecK h) {
		for (int i = 0; i < dilithiumK; ++i) {
			this.GetVectorIndex(i).PolyUseHint(u.GetVectorIndex(i), h.GetVectorIndex(i));
		}
	}

	public virtual void ShiftLeft() {
		for (int i = 0; i < dilithiumK; ++i) {
			this.GetVectorIndex(i).ShiftLeft();
		}
	}

	public override string ToString() {
		string @out = "[";
		for (int i = 0; i < dilithiumK; i++) {
			@out += i + " " + this.GetVectorIndex(i).ToString();
			if (i == dilithiumK - 1) {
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
