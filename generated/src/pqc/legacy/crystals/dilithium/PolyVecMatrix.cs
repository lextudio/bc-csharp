namespace Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;

using Org.BouncyCastle.Sharpen;

internal partial class PolyVecMatrix {
	private readonly int dilithiumK;

	private readonly int dilithiumL;

	private readonly PolyVecL[] mat;

	/// <summary>PolyVecL Matrix of size K</summary>
	/// <param name="engine">source engine for the matrix to be used by.</param>
	public PolyVecMatrix(DilithiumEngine engine) {
		this.dilithiumK = engine.GetDilithiumK();
		this.dilithiumL = engine.GetDilithiumL();
		this.mat = new PolyVecL[dilithiumK];
		for (int i = 0; i < dilithiumK; i++) {
			mat[i] = new PolyVecL(engine);
		}
	}

	public virtual void PointwiseMontgomery(PolyVecK t, PolyVecL v) {
		int i;
		for (i = 0; i < dilithiumK; ++i) {
			t.GetVectorIndex(i).PointwiseAccountMontgomery(mat[i], v);
		}
	}

	public virtual void ExpandMatrix(byte[] rho) {
		int i;
		int j;
		for (i = 0; i < dilithiumK; ++i) {
			for (j = 0; j < dilithiumL; ++j) {
				this.mat[i].GetVectorIndex(j).UniformBlocks(rho, unchecked((ushort)((short)((i << 8) + j))));
			}
		}
	}

	private string AddString() {
		string @out = "[";
		int i;
		for (i = 0; i < dilithiumK; i++) {
			@out += "Outer Matrix " + i + " [";
			@out += this.mat[i].ToString();
			if (i == dilithiumK - 1) {
				@out += "]\n";
				continue;
			}
			@out += "],\n";
		}
		@out += "]\n";
		return @out;
	}

	public virtual string ToString(string name) {
		return name + ": \n" + this.AddString();
	}
}
